package share

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/celtiberi/hogman/core/internal/clierr"
	"github.com/celtiberi/hogman/core/join/internal/fsutil"
	"github.com/celtiberi/hogman/core/join/internal/link"
	"github.com/celtiberi/hogman/core/join/internal/mesh"
	"github.com/celtiberi/hogman/core/join/internal/penapi"
	"github.com/celtiberi/hogman/core/join/internal/platform"
	"github.com/celtiberi/hogman/core/join/internal/state"
	"github.com/celtiberi/hogman/core/join/internal/ui"
)

// StartOptions configures `hogman share`.
type StartOptions struct {
	Pen             string
	ControlCA       string
	Note            string
	NoteSet         bool
	PrivateName     bool
	Background      bool
	Foreground      bool
	NoService       bool
	StateDir        string
	EnrollOnly      bool
	UpstreamHost    string
	IdentityHeaders bool
	FromCode        bool
}

// EnsureBinaryFunc ensures the canonical hogman binary under configBase is up to date.
type EnsureBinaryFunc func(configBase string) (string, error)

func Start(name, what, rawLink string, o StartOptions, u *ui.UI, ensureBin EnsureBinaryFunc) error {
	cleanName, target, folder, explicitDir, err := validateStartArgs(name, what, o)
	if err != nil {
		return err
	}
	cfg, key, err := resolveStartConfig(cleanName, what, rawLink, target, folder, explicitDir, o, u)
	if err != nil {
		return err
	}
	dir, fresh, err := prepareShareDir(cfg, key, rawLink, explicitDir, o, u)
	if err != nil {
		return err
	}
	if cfg.IdentityHeaders {
		if warn := FormatIdentityTCPWarning(cfg.Target); warn != "" {
			u.Say("\n⚠ Warning: %s", warn)
		}
	}
	return runStartMode(dir, what, explicitDir, cfg, fresh, o, u, ensureBin)
}

func validateStartArgs(name, what string, o StartOptions) (cleanName, target string, folder bool, explicitDir string, err error) {
	cleanName = strings.ToLower(strings.TrimSpace(name))
	if o.PrivateName {
		if cleanName != "" {
			return "", "", false, "", clierr.Errorf("cannot pass both a share name (%q) and --private-name", cleanName)
		}
	} else {
		if !NameRE.MatchString(cleanName) || cleanName == "list" || cleanName == "stop" {
			return "", "", false, "", clierr.Errorf("%q can't be a name: use lowercase letters, digits and dashes, like blog or my-notes", cleanName)
		}
		if IsReservedName(cleanName) {
			return "", "", false, "", clierr.Errorf("%q is reserved by the network and can't be used as a share name", cleanName)
		}
	}
	target, folder, err = ParseTarget(what)
	if err != nil {
		return "", "", false, "", err
	}
	if uh := strings.TrimSpace(o.UpstreamHost); uh != "" {
		if !strings.HasPrefix(target, "unix://") {
			return "", "", false, "", clierr.Errorf("--upstream-host is only supported for unix:// share targets")
		}
		if strings.ContainsAny(uh, " \t\r\n/\\@") || strings.Contains(uh, "://") {
			return "", "", false, "", clierr.Errorf("invalid --upstream-host %q (expected a bare hostname or host:port)", uh)
		}
	}
	if o.Background && o.Foreground {
		return "", "", false, "", clierr.Errorf("cannot combine --background and --foreground")
	}
	if o.EnrollOnly && o.Background {
		return "", "", false, "", clierr.Errorf("--enroll-only cannot be combined with --background")
	}
	explicitDir = strings.TrimSpace(o.StateDir)
	if explicitDir != "" && o.Background {
		return "", "", false, "", clierr.Errorf("--background is not supported with --state-dir; run the container in the foreground")
	}
	if explicitDir != "" {
		absDir, err := filepath.Abs(explicitDir)
		if err != nil {
			return "", "", false, "", err
		}
		explicitDir = absDir
	}
	return cleanName, target, folder, explicitDir, nil
}

func resolveStartConfig(name, what, rawLink, target string, folder bool, explicitDir string, o StartOptions, u *ui.UI) (*state.ShareConfig, string, error) {
	var cfg *state.ShareConfig
	key := ""
	if explicitDir != "" && rawLink == "" {
		if old, err := state.LoadShare(explicitDir); err == nil {
			if o.PrivateName {
				if !old.PrivateName {
					return nil, "", clierr.Errorf("state directory %s is enrolled for share %q (not --private-name)", explicitDir, old.Name)
				}
				if old.Name == "" {
					return nil, "", clierr.Errorf("state directory %s has no assigned private name yet; re-enroll with a share link", explicitDir)
				}
				cfgCopy := *old
				cfg = &cfgCopy
			} else {
				if old.Name != "" && old.Name != name {
					return nil, "", clierr.Errorf("state directory %s is enrolled for share %q, not %q", explicitDir, old.Name, name)
				}
				cfgCopy := *old
				cfg = &cfgCopy
				cfg.Name = name
			}
		}
	}
	if cfg == nil {
		var err error
		switch {
		case rawLink != "":
			cfg, key, err = fromLink(name, rawLink, o, u)
		case explicitDir != "":
			if o.PrivateName {
				return nil, "", clierr.Errorf("state directory %s is not enrolled yet. Enroll once with a share link:\n  hogman share --private-name %s --state-dir %s --enroll-only --link-stdin", explicitDir, what, explicitDir)
			}
			return nil, "", clierr.Errorf("state directory %s is not enrolled yet. Enroll once with a share link:\n  hogman share %s %s --state-dir %s --enroll-only --link-stdin", explicitDir, name, what, explicitDir)
		default:
			cfg, key, err = fromMembership(name, o, u)
		}
		if err != nil {
			return nil, "", err
		}
	}
	if o.PrivateName {
		cfg.PrivateName = true
	}
	cfg.Target, cfg.Folder = target, folder
	cfg.IdentityHeaders = o.IdentityHeaders
	if cfg.IdentityHeaders {
		if err := ValidateIdentityTarget(cfg.Target, cfg.Folder); err != nil {
			return nil, "", err
		}
	}
	if uh := strings.TrimSpace(o.UpstreamHost); uh != "" {
		cfg.UpstreamHost = uh
	}
	return cfg, key, nil
}

func prepareShareDir(cfg *state.ShareConfig, key, rawLink, explicitDir string, o StartOptions, u *ui.UI) (string, bool, error) {
	if o.PrivateName && explicitDir == "" && cfg.Name == "" {
		dir, err := bootstrapPrivateShareDir(cfg, key, o, u)
		return dir, true, err
	}
	return prepareNamedShareDir(cfg, key, rawLink, explicitDir, o, u)
}

func bootstrapPrivateShareDir(cfg *state.ShareConfig, key string, o StartOptions, u *ui.UI) (string, error) {
	if key == "" {
		return "", clierr.Errorf("no way to add a device for this share")
	}
	randHex, err := state.GenerateHexToken(4)
	if err != nil {
		return "", err
	}
	cfg.BootstrapHostname = "site-" + randHex
	cfg.Note = ResolveNote(nil, o.Note, o.NoteSet)
	stagingDir := filepath.Join(state.SharesBase(), cfg.Zone, ".pending-"+randHex)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return "", err
	}
	if err := cfg.Save(stagingDir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(stagingDir, "authkey"), []byte(key), 0o600); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	if cfg.Note == "" {
		u.Say("%s", FormatPrivateNoteTip())
	}
	u.Step("Claiming a private hostname on %s", cfg.Zone)
	claimSpin := u.Spin("Claiming private hostname on %s", cfg.Zone)
	bctx, bstop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = ClaimPrivateNameBootstrap(bctx, stagingDir, cfg)
	bstop()
	claimSpin.Stop()
	if err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", err
	}
	dir := state.ShareDir(cfg.Zone, cfg.Name)
	if err := os.Rename(stagingDir, dir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return "", clierr.Errorf("could not move private share state into %s: %v", dir, err)
	}
	u.Say("%s", FormatPrivateNameNotice(cfg.FQDN()))
	return dir, nil
}

func prepareNamedShareDir(cfg *state.ShareConfig, key, rawLink, explicitDir string, o StartOptions, u *ui.UI) (string, bool, error) {
	dir := state.ShareDir(cfg.Zone, cfg.Name)
	if explicitDir != "" {
		dir = explicitDir
	}
	var prev *state.ShareConfig
	fresh := true
	if old, err := state.LoadShare(dir); err == nil {
		if explicitDir == "" {
			if pid := PID(dir); pid != 0 && pid != os.Getpid() {
				return "", false, clierr.Errorf("%s is already being shared from this computer (process %d). Stop it first: hogman share stop %s", old.URL(), pid, cfg.Name)
			}
		}
		_, hasUnspentKey := os.Stat(filepath.Join(dir, "authkey"))
		st := state.ReadShareStatus(dir)
		staleDevice := hasUnspentKey == nil || (st.State == "error" && st.Error != "" && IsPermanentNodeError(false, "", errors.New(st.Error)))
		if rawLink != "" && key != "" && staleDevice {
			// Replacing a dead/aborted share with a fresh server link.
			_ = os.RemoveAll(filepath.Join(dir, "node"))
			_ = os.RemoveAll(filepath.Join(dir, "acme"))
			_ = os.RemoveAll(filepath.Join(dir, "authkey"))
			_ = os.Remove(filepath.Join(dir, shareReadyMarker))
			if cfg.Name != "" && cfg.Zone != "" {
				purgeShareCertWarn(dir, cfg.FQDN())
			}
			if cfg.ControlCA == "" {
				cfg.ControlCA = old.ControlCA
			}
			prev = old
		} else {
			key = "" // this share already has its device; reuse it
			cfg.ControlCA = old.ControlCA
			if cfg.UpstreamHost == "" {
				cfg.UpstreamHost = old.UpstreamHost
			}
			if old.PrivateName {
				cfg.PrivateName = true
			}
			if cfg.Name == "" {
				cfg.Name = old.Name
			}
			prev = old
			fresh = false
		}
	} else if key == "" {
		return "", false, clierr.Errorf("no way to add a device for this share")
	}
	if cfg.PrivateName && cfg.Name == "" && cfg.BootstrapHostname == "" {
		if randHex, rerr := state.GenerateHexToken(4); rerr == nil {
			cfg.BootstrapHostname = "site-" + randHex
		}
	}
	cfg.Note = ResolveNote(prev, o.Note, o.NoteSet)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false, err
	}
	if err := cfg.Save(dir); err != nil {
		return "", false, err
	}
	if key != "" {
		if err := fsutil.WriteFileAtomic(filepath.Join(dir, "authkey"), []byte(key), 0o600); err != nil {
			return "", false, err
		}
	}
	if fresh {
		if cfg.PrivateName {
			if cfg.Note == "" {
				u.Say("%s", FormatPrivateNoteTip())
			}
		} else {
			u.Say("%s", FormatCertLogNotice(cfg.FQDN()))
		}
	}
	return dir, fresh, nil
}

func runStartMode(dir, what, explicitDir string, cfg *state.ShareConfig, fresh bool, o StartOptions, u *ui.UI, ensureBin EnsureBinaryFunc) error {
	if o.EnrollOnly {
		if cfg.Name != "" {
			u.Step("Enrolling %s into %s", cfg.URL(), dir)
		} else {
			u.Step("Enrolling a private-name share on %s into %s", cfg.Zone, dir)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		ctx, cancelReady := context.WithCancel(ctx)
		defer cancelReady()
		return Serve(ctx, dir, u, func(c *state.ShareConfig) {
			u.Say("\n✓ Enrolled %s in %s.", c.URL(), dir)
			cancelReady()
		})
	}
	if !o.Foreground && explicitDir == "" {
		err := runBackground(dir, cfg, o, u, ensureBin)
		if err != nil && fresh {
			// If UndoFresh already removed share.json, also clean up leftover
			// copied binary/log/status files so failed shares leave no orphan dirs.
			if _, statErr := os.Stat(filepath.Join(dir, "share.json")); os.IsNotExist(statErr) {
				_ = os.RemoveAll(dir)
			}
		}
		return err
	}
	if explicitDir == "" {
		platform.StopShareService(cfg)
	}
	if cfg.Name != "" {
		u.Step("Sharing %s as %s", cfg.Showing(), cfg.URL())
	} else {
		u.Step("Sharing %s under a private hostname on %s", cfg.Showing(), cfg.Zone)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return Serve(ctx, dir, u, func(c *state.ShareConfig) {
		printReady(u, c, shareForeground)
		if c.PrivateName && explicitDir == "" {
			u.Say("  Stop: Ctrl-C. The name stays yours: run 'hogman share %s %s --foreground' to bring it back.", c.Name, what)
		} else {
			u.Say("  Stop: Ctrl-C. The name stays yours: run the same command to bring it back.")
		}
	})
}

type shareRunMode int

const (
	shareForeground shareRunMode = iota + 1
	shareBackgroundDetached
	shareBackgroundManaged
)

func printReady(u *ui.UI, c *state.ShareConfig, mode shareRunMode) {
	u.Say("\n✓ %s is up.", c.URL())
	u.Say("  Everyone in the pen can open it.")
	u.Say("  It shows %s.", c.Showing())
	switch mode {
	case shareBackgroundManaged:
		u.Say("  It runs in the background and starts by itself when you log in.")
	case shareBackgroundDetached:
		u.Say("  It runs in the background until this computer restarts.")
	}
	stopCmd := shareStopCommand(runtime.GOOS, c.Name)
	if c.PrivateName {
		u.Say("  Take it down and retire the private name: %s", stopCmd)
	} else {
		u.Say("  Take it down and give the name back: %s", stopCmd)
	}
}

func shareStopCommand(goos, name string) string {
	if goos == "windows" {
		return fmt.Sprintf(`~\hogman.exe share stop %s`, name)
	}
	return fmt.Sprintf("hogman share stop %s", name)
}

func fromLink(name, raw string, o StartOptions, u *ui.UI) (*state.ShareConfig, string, error) {
	l, err := link.Parse(raw)
	if err != nil {
		return nil, "", clierr.Errorf("%v", err)
	}
	if l.CodeHint == "c" {
		return nil, "", clierr.Errorf("pen codes join a personal device, not a shared server. Use a one-time server setup code (from Add a site → On another computer on your pen's home page)")
	}
	if l.CodeHint == "d" || l.CodeHint == "i" {
		return nil, "", clierr.Errorf("that is a personal join/invite code. Use a one-time server setup code (from Add a site → On another computer on your pen's home page)")
	}
	if l.IsPenCode && !o.FromCode {
		return nil, "", clierr.Errorf("pen codes join a personal device, not a shared server. To share with a one-time server setup code (from Add a site → On another computer on your pen's home page), pass --code <pen>/<code>")
	}
	isShortServerCode := l.InviteToken != "" && (l.ForShare || (o.FromCode && l.ShortCode != ""))
	if l.DeviceKey == "" && !isShortServerCode {
		return nil, "", clierr.Errorf("that is an invite. Use a one-time server setup code (from Add a site → On another computer on your pen's home page)")
	}
	client, err := penapi.ControlClient(o.ControlCA)
	if err != nil {
		return nil, "", err
	}
	u.Step("Checking the network at %s", l.Host)
	checkSpin := u.Spin("Checking %s", l.Host)
	n, err := penapi.FetchNetwork(client, l.Host)
	checkSpin.Stop()
	if err != nil {
		return nil, "", err
	}
	if n.DNSServer == "" {
		return nil, "", clierr.Errorf("this pen's server is too old to share from here (it does not publish its DNS address)")
	}
	authKey := l.DeviceKey
	if authKey == "" {
		redeemSpin := u.Spin("Redeeming server setup code")
		en, rerr := penapi.RedeemWithPurpose(client, l.Host, l.InviteToken, "", "share")
		redeemSpin.Stop()
		if rerr != nil {
			if penapi.IsInvalidToken(rerr) {
				return nil, "", clierr.Errorf("%s", penapi.FriendlyInvalidTokenMessage(l.CodeHint, l.IsPenCode, true))
			}
			return nil, "", clierr.Errorf("the server setup code was not accepted: %v", rerr)
		}
		if en.Kind != "server" || en.AuthKey == "" {
			return nil, "", clierr.Errorf("refusing: this code did not yield a server share key")
		}
		authKey = en.AuthKey
	}
	cfg := &state.ShareConfig{Name: name, Zone: n.Zone, LoginServer: n.LoginServer, DNSServer: n.DNSServer}
	if o.ControlCA != "" {
		b, err := os.ReadFile(o.ControlCA)
		if err != nil {
			return nil, "", clierr.Errorf("--control-ca: %v", err)
		}
		cfg.ControlCA = string(b)
	}
	return cfg, authKey, nil
}

func fromMembership(name string, o StartOptions, u *ui.UI) (*state.ShareConfig, string, error) {
	joined := MyPens()
	p, err := ResolvePenConnWithHosted(joined, HostedOnlyPens(joined), o.Pen, u)
	if err != nil {
		return nil, "", err
	}
	c, err := p.MemberClient()
	if err != nil {
		return nil, "", err
	}
	var me penapi.MeView
	meSpin := u.Spin("Checking membership on %s", p.Zone)
	_, meErr := penapi.HomeAPI(c, p.Zone, "GET", "/me", nil, &me)
	meSpin.Stop()
	if meErr != nil {
		return nil, "", clierr.Errorf("could not reach home.%s as you: %v", p.Zone, meErr)
	}
	if me.Network == nil || me.Network.DNSServer == "" {
		return nil, "", clierr.Errorf("this pen's server is too old for sharing; ask its keeper to upgrade it")
	}
	loginHost := strings.TrimPrefix(p.LoginServer, "https://")
	if err := penapi.ValidateNetworkInfo(loginHost, me.Network); err != nil {
		return nil, "", err
	}
	if me.Network.Zone != p.Zone || me.Network.LoginServer != p.LoginServer {
		return nil, "", clierr.Errorf("refusing: %s returned mismatched network identity (%s at %s)", p.Zone, me.Network.Zone, me.Network.LoginServer)
	}
	cfg := &state.ShareConfig{Name: name, Zone: p.Zone, LoginServer: me.Network.LoginServer,
		DNSServer: me.Network.DNSServer, ControlCA: p.ControlCA}
	if name != "" {
		if old, err := state.LoadShare(state.ShareDir(p.Zone, name)); err == nil && old.Zone == p.Zone {
			return cfg, "", nil // already has its device
		}
	}
	if me.ThisDevice.Kind == "server" {
		return nil, "", clierr.Errorf("this computer is one of your servers, so it can't add devices.\n  Share from a personal device, or with a server link: hogman share NAME WHAT '<server link>'")
	}
	if name == "" {
		u.Step("Adding a server for a private-name share on %s to your devices (%s)", p.Zone, me.Member.Handle)
	} else {
		u.Step("Adding a server for %s.%s to your devices (%s)", name, p.Zone, me.Member.Handle)
	}
	var dk deviceMintResponse
	devSpin := u.Spin("Registering server on %s", p.Zone)
	_, devErr := penapi.HomeAPI(c, p.Zone, "POST", "/devices", map[string]string{"kind": "server"}, &dk)
	devSpin.Stop()
	if devErr != nil {
		return nil, "", clierr.Errorf("the pen would not add a server: %v", devErr)
	}
	authKey, err := resolveMintedServerAuthKey(dk, p.Zone, loginHost, p.ControlCA, u)
	if err != nil {
		return nil, "", err
	}
	return cfg, authKey, nil
}

type deviceMintResponse struct {
	AuthKey  string `json:"auth_key"`
	Code     string `json:"code"`
	JoinLink string `json:"join_link"`
}

func resolveMintedServerAuthKey(dk deviceMintResponse, zone, loginHost, controlCA string, u *ui.UI) (string, error) {
	if dk.AuthKey != "" {
		return dk.AuthKey, nil
	}
	redeemToken := ""
	if dk.JoinLink != "" {
		if parsed, perr := link.Parse(dk.JoinLink); perr == nil {
			if parsed.DeviceKey != "" {
				return parsed.DeviceKey, nil
			}
			if parsed.InviteToken != "" {
				redeemToken = parsed.InviteToken
			}
		}
	}
	if redeemToken == "" && strings.TrimSpace(dk.Code) != "" {
		if canon, ok := link.CanonicalizePenCode(dk.Code); ok {
			redeemToken = link.OneTimeCodeTokenPrefix + canon
		}
	}
	if redeemToken == "" {
		return "", nil
	}
	ctrlClient, cerr := penapi.ControlClientWithPEM(controlCA)
	if cerr != nil {
		return "", cerr
	}
	redeemSpin := u.Spin("Activating server on %s", zone)
	en, rerr := penapi.RedeemWithPurpose(ctrlClient, loginHost, redeemToken, "", "share")
	redeemSpin.Stop()
	if rerr != nil {
		return "", clierr.Errorf("the pen would not activate the server: %v", rerr)
	}
	if en.Kind != "server" || en.AuthKey == "" {
		return "", clierr.Errorf("refusing: the pen did not issue a server key")
	}
	return en.AuthKey, nil
}

// StartBackground launches the share service (or detached process) using the canonical binary.
func StartBackground(dir string, c *state.ShareConfig, noService bool, u *ui.UI, ensureBin EnsureBinaryFunc) (bool, int, error) {
	bin, err := ensureBin(state.ConfigBase())
	if err != nil {
		return false, 0, err
	}
	return platform.StartShareServiceWithBinary(bin, dir, c, noService, u.Note)
}

// PID is the live hogman process serving a share in the background, or 0.
func PID(dir string) int {
	pid, _ := platform.ReadLiveHogmanPID(filepath.Join(dir, "share.pid"))
	return pid
}

func runBackground(dir string, c *state.ShareConfig, o StartOptions, u *ui.UI, ensureBin EnsureBinaryFunc) error {
	_ = os.Remove(filepath.Join(dir, "status.json"))
	fsutil.RemovePIDFile(filepath.Join(dir, "share.pid"))
	u.Step("Sharing %s as %s, in the background", c.Showing(), c.URL())
	managed, pid, err := StartBackground(dir, c, o.NoService, u, ensureBin)
	if err != nil {
		return err
	}
	return WaitBackground(dir, c, managed, pid, 4*time.Minute, u, func() {
		Stop(dir, c)
	})
}

// ErrWaitTimeout reports that a background share did not reach "up" before the
// caller's deadline elapsed.
var ErrWaitTimeout = errors.New("the share did not come up in time")

func WaitBackground(dir string, c *state.ShareConfig, managed bool, pid int, timeout time.Duration, u *ui.UI, stopFn func()) error {
	logPath := filepath.Join(dir, "share.log")
	poll := time.Second
	if timeout < poll {
		poll = max(10*time.Millisecond, timeout/2)
	}
	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	start := time.Now()
	deadline := start.Add(timeout)
	warnedNoStatus := false
	sp := u.Spin("Starting %s", c.URL())
	defer sp.Stop()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			sp.Stop()
			if stopFn != nil {
				stopFn()
			}
			return clierr.Errorf("cancelled while starting %s", c.URL())
		case <-time.After(poll):
		}
		st := state.ReadShareStatus(dir)
		if st.State == "starting" && st.Detail != "" {
			sp.Update("%s", st.Detail)
		}
		if (!managed || pid > 0) && st.State != "up" && st.State != "error" && !platform.ProcessIsHogman(pid, "") {
			sp.Stop()
			if stopFn != nil {
				stopFn()
			}
			return clierr.Errorf("the share stopped before it came up. Log: %s", logPath)
		}
		if managed && st.State == "" && !warnedNoStatus && time.Since(start) >= 15*time.Second {
			warnedNoStatus = true
			u.Note("still waiting for the background service to start; check %s if it does not come up", logPath)
		}
		switch st.State {
		case "up":
			sp.Stop()
			mode := shareBackgroundDetached
			if managed {
				mode = shareBackgroundManaged
			}
			printReady(u, c, mode)
			return nil
		case "error":
			sp.Stop()
			if stopFn != nil {
				stopFn()
			}
			return clierr.Errorf("%s", st.Error)
		}
	}
	sp.Stop()
	if stopFn != nil {
		stopFn()
	}
	return fmt.Errorf("%w. Log: %s", ErrWaitTimeout, logPath)
}

func Stop(dir string, c *state.ShareConfig) {
	platform.StopShareService(c)
	StopProcess(dir)
}

func StopProcess(dir string) {
	platform.StopPIDFile(filepath.Join(dir, "share.pid"), 5*time.Second)
}

func ListState(running, managed bool) string {
	switch {
	case running && managed:
		return "running in the background, starts at login"
	case running:
		return "running in the background"
	case managed:
		return "stopped (starts at login)"
	default:
		return "not running"
	}
}

type ListItem struct {
	Name    string `json:"name"`
	Zone    string `json:"zone"`
	URL     string `json:"url"`
	Target  string `json:"target"`
	Folder  bool   `json:"folder"`
	Note    string `json:"note,omitempty"`
	Private bool   `json:"private,omitempty"`
	Running bool   `json:"running"`
	Managed bool   `json:"managed"`
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
}

func CollectListItems(dirs []string) []ListItem {
	items := make([]ListItem, 0, len(dirs))
	for _, d := range dirs {
		c, err := state.LoadShare(d)
		if err != nil {
			continue
		}
		running := PID(d) != 0
		managed := platform.ShareServiceConfigured(c)
		stateLabel := ListState(running, managed)
		errMsg := ""
		if !running {
			if st := state.ReadShareStatus(d); st.State == "error" && st.Error != "" {
				errMsg = link.SingleLine(st.Error)
				stateLabel += ": " + errMsg
			}
		}
		items = append(items, ListItem{
			Name:    c.Name,
			Zone:    c.Zone,
			URL:     c.URL(),
			Target:  c.Target,
			Folder:  c.Folder,
			Note:    c.Note,
			Private: c.PrivateName,
			Running: running,
			Managed: managed,
			State:   stateLabel,
			Error:   errMsg,
		})
	}
	return items
}

func FormatListTable(w io.Writer, items []ListItem) {
	hasNote := false
	for _, item := range items {
		if item.Note != "" {
			hasNote = true
			break
		}
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if hasNote {
		fmt.Fprintln(tw, "NAME\tPEN\tURL\tTARGET\tNOTE\tSTATUS")
	} else {
		fmt.Fprintln(tw, "NAME\tPEN\tURL\tTARGET\tSTATUS")
	}
	for _, item := range items {
		pen := link.ShortPenLabel(item.Zone)
		if hasNote {
			noteCol := item.Note
			if noteCol == "" {
				noteCol = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", item.Name, pen, item.URL, item.Target, noteCol, item.State)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", item.Name, pen, item.URL, item.Target, item.State)
		}
	}
	_ = tw.Flush()
}

func List(zone string, asJSON bool, u *ui.UI) error {
	all := state.AllShares("")
	resolvedZone, err := ResolveZoneFilter(all, zone, u)
	if err != nil {
		return err
	}
	dirs := state.AllShares(resolvedZone)
	if asJSON {
		return u.WriteJSON(CollectListItems(dirs))
	}
	if len(dirs) == 0 {
		if resolvedZone != "" {
			u.Say("This computer shares nothing on %s.", resolvedZone)
		} else {
			u.Say("This computer shares nothing. Start with: hogman share <name> <target>")
		}
		return nil
	}
	FormatListTable(u.OutWriter(), CollectListItems(dirs))
	return nil
}

func NormalizeLookup(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(s, ".")
}

func MatchesLookup(shareName, shareZone, query string) bool {
	if query == "" {
		return false
	}
	sn := strings.ToLower(shareName)
	sz := strings.ToLower(shareZone)
	if query == sn || query == sn+"."+sz {
		return true
	}
	if pen := link.ShortPenLabel(sz); pen != "" && query == sn+"."+pen {
		return true
	}
	return false
}

func FormatActiveSharesHint(dirs []string) string {
	if len(dirs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n  Active shares on this computer:")
	for _, d := range dirs {
		name := filepath.Base(d)
		zone := filepath.Base(filepath.Dir(d))
		fmt.Fprintf(&sb, "\n    hogman share stop %s   (%s)", name, link.ShortPenLabel(zone))
	}
	return sb.String()
}

func StopUsageError(zone string, u *ui.UI) error {
	all := state.AllShares("")
	dirs := all
	if resolvedZone, err := ResolveZoneFilter(all, zone, u); err == nil {
		dirs = state.AllShares(resolvedZone)
	}
	if len(dirs) == 0 {
		return clierr.UsageErrorf("usage: hogman share stop <name>\n  This computer currently shares nothing.")
	}
	return clierr.UsageErrorf("usage: hogman share stop <name>%s", FormatActiveSharesHint(dirs))
}

func Find(name, zone string, u *ui.UI) (string, error) {
	query := NormalizeLookup(name)
	all := state.AllShares("")
	resolvedZone, err := ResolveZoneFilter(all, zone, u)
	if err != nil {
		return "", err
	}
	dirs := state.AllShares(resolvedZone)
	var hits []string
	for _, d := range dirs {
		if MatchesLookup(filepath.Base(d), filepath.Base(filepath.Dir(d)), query) {
			hits = append(hits, d)
		}
	}
	switch len(hits) {
	case 0:
		if len(dirs) > 0 {
			return "", clierr.Errorf("this computer doesn't share anything called %s%s", strings.TrimSpace(name), FormatActiveSharesHint(dirs))
		}
		return "", clierr.Errorf("this computer doesn't share anything called %s (see: hogman share list)", strings.TrimSpace(name))
	case 1:
		return hits[0], nil
	}
	if u.IsTerminal() {
		u.Say("%s is shared on more than one pen:", query)
		for i, d := range hits {
			u.Say("  %d) %s", i+1, filepath.Base(filepath.Dir(d)))
		}
		ans := strings.TrimSpace(u.Ask(fmt.Sprintf("  Choose a pen [1-%d]: ", len(hits))))
		idx, err := strconv.Atoi(ans)
		if err != nil || idx < 1 || idx > len(hits) {
			return "", clierr.Errorf("cancelled: choose a number between 1 and %d (or pass --pen <zone>)", len(hits))
		}
		return hits[idx-1], nil
	}
	return "", clierr.Errorf("%s is shared on more than one pen here; pick one with --pen <zone> or set HOGMAN_PEN", query)
}

func StopCmd(name, pen string, force bool, u *ui.UI) error {
	dir, err := Find(name, pen, u)
	if err != nil {
		return err
	}
	c, err := state.LoadShare(dir)
	if err != nil {
		return err
	}
	u.Step("Taking down %s", c.URL())
	stopSpin := u.Spin("Stopping %s", c.URL())
	err = RemoveWithOptions(dir, c, 30*time.Second, force, u)
	stopSpin.Stop()
	if err != nil {
		return err
	}
	if c.PrivateName {
		u.Say("\n✓ %s is down, and its private name is retired.", c.URL())
	} else {
		u.Say("\n✓ %s is down, and the name is free again.", c.URL())
	}
	return nil
}

// RemoveLocalOnly stops a share's process and login service and deletes its
// local state without contacting the pen server (used when the pen has been
// confirmed deleted via 410 Gone).
func RemoveLocalOnly(dir string, c *state.ShareConfig) error {
	Stop(dir, c)
	if c != nil && c.Name != "" && c.Zone != "" {
		purgeShareCertWarn(dir, c.FQDN())
	}
	return os.RemoveAll(dir)
}

// RemoveForLeave tears down a share during `hogman leave`, bounding network
// wait and cleaning up local state even if the pen already removed it or is
// unreachable.
func RemoveForLeave(dir string, c *state.ShareConfig, u *ui.UI) error {
	return RemoveWithOptions(dir, c, 15*time.Second, true, u)
}

func RemoveWithOptions(dir string, c *state.ShareConfig, timeout time.Duration, cleanupOnUnreachable bool, u *ui.UI) error {
	Stop(dir, c)
	purgeCert := func() {
		if c != nil && c.Name != "" && c.Zone != "" {
			purgeShareCertWarn(dir, c.FQDN())
		}
	}
	// Never got as far as joining the pen (its one-time key is still unused,
	// or has expired): there's nothing on the pen to give back.
	if _, err := os.Stat(filepath.Join(dir, "authkey")); err == nil {
		u.Note("%s never came up; removed it from this computer", c.URL())
		purgeCert()
		return os.RemoveAll(dir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	node, _, hc, err := OpenNode(ctx, dir, c)
	if err != nil {
		if IsPermanent(err) {
			u.Note("%s was already removed from the pen; cleaned up local files", c.URL())
			purgeCert()
			return os.RemoveAll(dir)
		}
		if cleanupOnUnreachable {
			u.Note("could not reach the pen for %s (%v); cleaned up local files (check your home page to remove the server if it is still listed)", c.URL(), link.SingleLine(err.Error()))
			purgeCert()
			return os.RemoveAll(dir)
		}
		return clierr.Errorf("could not reach the pen (%v).\n  Remove the server on your home page instead, then delete %s", err, dir)
	}
	err = GiveBackWith(ctx, hc, c, mesh.TsnetNeedsLogin(node), u)
	node.Close()
	if err != nil {
		if cleanupOnUnreachable {
			u.Note("could not give back %s (%v); cleaned up local files", c.URL(), link.SingleLine(err.Error()))
			purgeCert()
			return os.RemoveAll(dir)
		}
		return clierr.Errorf("%v\n  Local files remain in %s; run 'hogman share stop %s --force' to remove them.", err, dir, c.Name)
	}
	purgeCert()
	return os.RemoveAll(dir)
}
