package api

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
)

const (
	startShMarker  = `HOGMAN_BAKED_HOST=""`
	startPS1Marker = `$HogmanBakedHost = ''`
	maxStartBytes  = 256 << 10 // 256 KiB hard ceiling for start.sh / start.ps1
)

var safeBakedGateHostRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]{0,252}$`)

type startScriptHandler struct {
	publicHost       string
	joinPageDir      string
	bundleDir        string
	expectedOwnerUID uint32
	logger           *slog.Logger
}

func newStartScriptHandler(publicHost, joinPageDir, bundleDir string, expectedOwnerUID uint32, logger *slog.Logger) *startScriptHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &startScriptHandler{
		publicHost:       strings.ToLower(strings.TrimSpace(publicHost)),
		joinPageDir:      strings.TrimSpace(joinPageDir),
		bundleDir:        strings.TrimSpace(bundleDir),
		expectedOwnerUID: expectedOwnerUID,
		logger:           logger,
	}
}

func (h *startScriptHandler) readScript(filename string) ([]byte, error) {
	if h.bundleDir != "" {
		if _, root, err := openPortalBundleRoot(h.bundleDir, h.expectedOwnerUID); err == nil {
			defer root.Close()
			if data, rerr := readRootRegularFile(root, filename, h.expectedOwnerUID, true); rerr == nil {
				return data, nil
			}
		}
	}
	if h.joinPageDir == "" {
		return nil, os.ErrNotExist
	}
	root, err := os.OpenRoot(h.joinPageDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRootRegularFile(root, filename, h.expectedOwnerUID, false)
}

func readRootRegularFile(root *os.Root, filename string, expectedOwnerUID uint32, checkOwner bool) ([]byte, error) {
	if !isSingleRelativeName(filename) {
		return nil, os.ErrInvalid
	}
	fi, err := root.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file %q", filename)
	}
	if checkOwner {
		if err := checkPortalBundleOwnerAndMode(fi, filename, expectedOwnerUID); err != nil {
			return nil, err
		}
	}
	if fi.Size() > maxStartBytes {
		return nil, fmt.Errorf("script %q exceeds %d bytes", filename, maxStartBytes)
	}
	f, err := root.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStartBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStartBytes {
		return nil, fmt.Errorf("script %q exceeds %d bytes", filename, maxStartBytes)
	}
	return data, nil
}

// bakeStartScript injects the pen's configured publicHost (never r.Host) into
// start.sh or start.ps1, failing closed if the host or marker is invalid.
func bakeStartScript(raw []byte, filename, publicHost string) ([]byte, error) {
	host := strings.ToLower(strings.TrimSpace(publicHost))
	if !safeBakedGateHostRE.MatchString(host) || strings.Contains(host, "..") {
		return nil, fmt.Errorf("invalid configured gate host %q", publicHost)
	}
	var marker, replacement []byte
	switch filename {
	case "start.sh":
		marker = []byte(startShMarker)
		replacement = []byte(`HOGMAN_BAKED_HOST='` + host + `'`)
	case "start.ps1":
		marker = []byte(startPS1Marker)
		replacement = []byte(`$HogmanBakedHost = '` + host + `'`)
	default:
		return nil, fmt.Errorf("unsupported start script %q", filename)
	}
	if bytes.Count(raw, marker) != 1 {
		return nil, fmt.Errorf("%s missing unique baked-host marker", filename)
	}
	return bytes.Replace(raw, marker, replacement, 1), nil
}

func (h *startScriptHandler) serve(w http.ResponseWriter, r *http.Request, filename string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := h.readScript(filename)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		h.logger.Error("failed to read start script", "file", filename, "err", err)
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	baked, err := bakeStartScript(raw, filename, h.publicHost)
	if err != nil {
		h.logger.Error("failed to bake gate host into start script", "file", filename, "err", err)
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(baked)
	}
}
