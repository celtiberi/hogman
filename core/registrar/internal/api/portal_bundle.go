package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// maxPortalBundleAssetBytes caps any single served static asset inside a
	// live web bundle (refuse oversize without truncation).
	maxPortalBundleAssetBytes int64 = 2 << 20
	bundleFallbackLogRepeat         = 5 * time.Minute
)

// portalFileServer serves portal static files either from a live-swappable
// web bundle (when bundleDir is configured, e.g. /srv/web/current/portal) or
// directly from fallbackDir (/srv/portal).
//
// When bundleDir is configured:
//   - Only the single "current" symlink under the parent web directory is
//     trusted, and its target must be a single relative directory name (<ver>).
//   - Every file inside <ver>/<subdir> is opened via os.Root with explicit
//     per-component Lstat verification so no internal symlink (not even an
//     intra-bundle symlink) or path escape is ever followed.
//   - If the bundle is missing, dangling, or invalid, every request falls back
//     to fallbackDir and logs an Error alert loudly (on startup, on every state
//     transition, and every 5 minutes while broken) so synthetic journal checks
//     catch broken bundles immediately.
type portalFileServer struct {
	fallbackDir string
	fallbackSrv http.Handler
	bundleDir   string
	logger      *slog.Logger
	now         func() time.Time

	mu           sync.Mutex
	lastState    string // "ok:<ver>" or "err:<msg>"
	lastErrLogAt time.Time
}

func newPortalFileServer(fallbackDir, bundleDir string, logger *slog.Logger) *portalFileServer {
	if logger == nil {
		logger = slog.Default()
	}
	p := &portalFileServer{
		fallbackDir: fallbackDir,
		fallbackSrv: http.FileServer(noDirListingFS{http.Dir(fallbackDir)}),
		bundleDir:   strings.TrimSpace(bundleDir),
		logger:      logger,
		now:         time.Now,
	}
	// Probe once on startup so a missing/broken configured bundle logs an Error
	// immediately even before the first portal HTTP request arrives.
	if p.bundleDir != "" {
		ver, root, err := openPortalBundleRoot(p.bundleDir)
		if err != nil {
			p.noteFallback(err)
		} else {
			_ = root.Close()
			p.noteHealthy(ver)
		}
	}
	return p
}

func (p *portalFileServer) noteHealthy(ver string) {
	state := "ok:" + ver
	p.mu.Lock()
	changed := p.lastState != state
	p.lastState = state
	p.lastErrLogAt = time.Time{}
	p.mu.Unlock()
	if changed {
		p.logger.Info("portal: serving web bundle", "version", ver, "bundle_dir", p.bundleDir)
	}
}

func (p *portalFileServer) noteFallback(err error) {
	now := p.now()
	errText := err.Error()
	state := "err:" + errText
	p.mu.Lock()
	shouldLog := p.lastState != state || p.lastErrLogAt.IsZero() || now.Sub(p.lastErrLogAt) >= bundleFallbackLogRepeat
	p.lastState = state
	if shouldLog {
		p.lastErrLogAt = now
	}
	p.mu.Unlock()
	if shouldLog {
		p.logger.Error("portal: ALERT web bundle unavailable or invalid; falling back to rootfs portal",
			"bundle_dir", p.bundleDir, "fallback_dir", p.fallbackDir, "err", err)
	}
}

func (p *portalFileServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.bundleDir == "" {
		p.fallbackSrv.ServeHTTP(w, r)
		return
	}
	ver, root, err := openPortalBundleRoot(p.bundleDir)
	if err != nil {
		p.noteFallback(err)
		p.fallbackSrv.ServeHTTP(w, r)
		return
	}
	defer root.Close()
	p.noteHealthy(ver)
	serveBundleAsset(w, r, root, p.logger)
}

func isSingleRelativeName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if filepath.IsAbs(name) || strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	return true
}

// openPortalBundleRoot validates bundleDir (<webRoot>/current/<subdir>) and
// returns the resolved version name and a confined os.Root pinned to
// <webRoot>/<ver>/<subdir>. Only the single "current" symlink is permitted.
func openPortalBundleRoot(bundleDir string) (string, *os.Root, error) {
	clean := filepath.Clean(bundleDir)
	if !filepath.IsAbs(clean) {
		return "", nil, fmt.Errorf("bundle path %q must be absolute", bundleDir)
	}
	sub := filepath.Base(clean)
	curDir := filepath.Dir(clean)
	if filepath.Base(curDir) != "current" || !isSingleRelativeName(sub) {
		return "", nil, fmt.Errorf("bundle path %q must end with /current/<subdir>", bundleDir)
	}
	webRoot := filepath.Dir(curDir)
	if webRoot == "" || webRoot == curDir {
		return "", nil, fmt.Errorf("bundle path %q has no parent web directory", bundleDir)
	}

	curInfo, err := os.Lstat(curDir)
	if err != nil {
		return "", nil, fmt.Errorf("stat current symlink: %w", err)
	}
	if curInfo.Mode()&os.ModeSymlink == 0 {
		return "", nil, fmt.Errorf("%q must be a symlink to a version directory", curDir)
	}
	target, err := os.Readlink(curDir)
	if err != nil {
		return "", nil, fmt.Errorf("readlink %q: %w", curDir, err)
	}
	if !isSingleRelativeName(target) {
		return "", nil, fmt.Errorf("refusing unsafe current symlink target %q", target)
	}

	parentRoot, err := os.OpenRoot(webRoot)
	if err != nil {
		return "", nil, fmt.Errorf("open web root %q: %w", webRoot, err)
	}
	defer parentRoot.Close()

	verInfo, err := parentRoot.Lstat(target)
	if err != nil {
		return "", nil, fmt.Errorf("stat version dir %q: %w", target, err)
	}
	if !verInfo.Mode().IsDir() {
		return "", nil, fmt.Errorf("version entry %q is not a real directory", target)
	}

	subRel := path.Join(target, sub)
	subInfo, err := parentRoot.Lstat(subRel)
	if err != nil {
		return "", nil, fmt.Errorf("stat bundle subdir %q: %w", subRel, err)
	}
	if !subInfo.Mode().IsDir() {
		return "", nil, fmt.Errorf("bundle subdir %q is not a real directory", subRel)
	}

	portalRoot, err := parentRoot.OpenRoot(subRel)
	if err != nil {
		return "", nil, fmt.Errorf("open bundle subdir %q: %w", subRel, err)
	}

	idxInfo, err := portalRoot.Lstat("index.html")
	if err != nil {
		_ = portalRoot.Close()
		return "", nil, fmt.Errorf("missing index.html in bundle %q: %w", target, err)
	}
	if !idxInfo.Mode().IsRegular() {
		_ = portalRoot.Close()
		return "", nil, fmt.Errorf("bundle %q index.html is not a regular file", target)
	}
	if idxInfo.Size() > maxPortalBundleAssetBytes {
		_ = portalRoot.Close()
		return "", nil, fmt.Errorf("bundle %q index.html exceeds size limit (%d bytes)", target, idxInfo.Size())
	}
	return target, portalRoot, nil
}

// cleanBundleRelPath validates r.URL.Path and returns a clean relative path
// inside the bundle root, plus whether the request ended in a trailing slash.
func cleanBundleRelPath(rawPath string) (rel string, trailingSlash bool, ok bool) {
	if rawPath == "" {
		return "index.html", true, true
	}
	if strings.ContainsAny(rawPath, "\x00\\") {
		return "", false, false
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", false, false
		}
	}
	trailingSlash = strings.HasSuffix(rawPath, "/")
	cleaned := strings.TrimPrefix(path.Clean("/"+rawPath), "/")
	if cleaned == "" || cleaned == "." {
		return "index.html", true, true
	}
	if trailingSlash {
		return path.Join(cleaned, "index.html"), true, true
	}
	return cleaned, false, true
}

// lstatNoSymlinks walks every component of rel inside root using Lstat so even
// intra-bundle symlinks are refused.
func lstatNoSymlinks(root *os.Root, rel string) (os.FileInfo, error) {
	parts := strings.Split(rel, "/")
	var cur string
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid path segment %q", part)
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink %q inside web bundle", cur)
		}
		if i < len(parts)-1 {
			if !fi.Mode().IsDir() {
				return nil, fmt.Errorf("non-directory intermediate path %q", cur)
			}
		} else {
			return fi, nil
		}
	}
	return nil, errors.New("empty path")
}

func serveBundleAsset(w http.ResponseWriter, r *http.Request, root *os.Root, logger *slog.Logger) {
	rel, trailingSlash, ok := cleanBundleRelPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	fi, err := lstatNoSymlinks(root, rel)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Error("portal: ALERT refusing unsafe path in web bundle", "path", rel, "err", err)
		}
		http.NotFound(w, r)
		return
	}
	if fi.Mode().IsDir() {
		if !trailingSlash {
			idxRel := path.Join(rel, "index.html")
			if idx, idxErr := lstatNoSymlinks(root, idxRel); idxErr == nil && idx.Mode().IsRegular() && idx.Size() <= maxPortalBundleAssetBytes {
				http.Redirect(w, r, "/"+rel+"/", http.StatusMovedPermanently)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	if !fi.Mode().IsRegular() {
		logger.Error("portal: ALERT refusing non-regular file in web bundle", "path", rel, "mode", fi.Mode().String())
		http.NotFound(w, r)
		return
	}
	if fi.Size() > maxPortalBundleAssetBytes {
		logger.Error("portal: ALERT refusing oversize file in web bundle", "path", rel, "size", fi.Size())
		http.NotFound(w, r)
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Error("portal: ALERT failed opening web bundle asset", "path", rel, "err", err)
		}
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || !os.SameFile(fi, stat) || stat.Size() > maxPortalBundleAssetBytes {
		logger.Error("portal: ALERT web bundle asset failed post-open verification", "path", rel)
		http.NotFound(w, r)
		return
	}
	// http.ServeContent handles Content-Type, HEAD, and range requests while
	// preserving the security headers already set by PortalHandler.
	http.ServeContent(w, r, stat.Name(), stat.ModTime(), f)
}
