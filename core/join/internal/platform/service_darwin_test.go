//go:build darwin

package platform

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"hogman/join/internal/state"
)

// TestDarwinLaunchPlistsPassPlutilLint renders both agent and share LaunchAgent
// plists with spaces and XML metacharacters in paths and validates them with
// macOS's real /usr/bin/plutil -lint and JSON round-trip parsing (I-19).
func TestDarwinLaunchPlistsPassPlutilLint(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "My Folder & Tools", "hogman")
	agentDir := filepath.Join(tmp, "Library", "Application Support", "hogman", "demo.pens.example.com")
	agentLog := filepath.Join(agentDir, "agent.log")

	agentPlist, err := RenderLaunchPlist(LaunchLabel("demo.pens.example.com"), bin, agentDir, agentLog)
	if err != nil {
		t.Fatalf("RenderLaunchPlist: %v", err)
	}
	agentPath := filepath.Join(tmp, "agent.plist")
	if err := os.WriteFile(agentPath, []byte(agentPlist), 0o644); err != nil {
		t.Fatalf("write agent.plist: %v", err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", agentPath).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint agent.plist failed: %v\n%s", err, out)
	}

	rawJSON, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", agentPath).Output()
	if err != nil {
		t.Fatalf("plutil -convert json agent.plist: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal agent plist json: %v", err)
	}
	if parsed["Label"] != "network.hogman.demo.pens.example.com" {
		t.Fatalf("unexpected agent Label: %v", parsed["Label"])
	}
	if parsed["RunAtLoad"] != true || parsed["KeepAlive"] != true {
		t.Fatalf("unexpected RunAtLoad/KeepAlive: %v / %v", parsed["RunAtLoad"], parsed["KeepAlive"])
	}
	argv, ok := parsed["ProgramArguments"].([]any)
	if !ok || len(argv) != 3 || argv[0] != bin || argv[1] != "agent" || argv[2] != agentDir {
		t.Fatalf("unexpected agent ProgramArguments: %#v", parsed["ProgramArguments"])
	}

	shareCfg := &state.ShareConfig{
		Name: "photos",
		Zone: "demo.pens.example.com",
	}
	shareDir := filepath.Join(tmp, "Library", "Application Support", "hogman", "shares", "photos.demo.pens.example.com")
	sharePlist, err := RenderShareLaunchPlist(shareCfg, bin, shareDir)
	if err != nil {
		t.Fatalf("RenderShareLaunchPlist: %v", err)
	}
	sharePath := filepath.Join(tmp, "share.plist")
	if err := os.WriteFile(sharePath, []byte(sharePlist), 0o644); err != nil {
		t.Fatalf("write share.plist: %v", err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", sharePath).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint share.plist failed: %v\n%s", err, out)
	}

	rawShareJSON, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", sharePath).Output()
	if err != nil {
		t.Fatalf("plutil -convert json share.plist: %v", err)
	}
	var shareParsed map[string]any
	if err := json.Unmarshal(rawShareJSON, &shareParsed); err != nil {
		t.Fatalf("unmarshal share plist json: %v", err)
	}
	if shareParsed["Label"] != "network.hogman.share.photos.demo.pens.example.com" {
		t.Fatalf("unexpected share Label: %v", shareParsed["Label"])
	}
	if ka, ok := shareParsed["KeepAlive"].(map[string]any); !ok || ka["SuccessfulExit"] != false {
		t.Fatalf("unexpected share KeepAlive: %#v", shareParsed["KeepAlive"])
	}
	sargv, ok := shareParsed["ProgramArguments"].([]any)
	if !ok || len(sargv) != 3 || sargv[0] != bin || sargv[1] != "__share-run" || sargv[2] != shareDir {
		t.Fatalf("unexpected share ProgramArguments: %#v", shareParsed["ProgramArguments"])
	}
}

// TestDarwinSystemProxyReadOnlyNoSudo verifies SetSystemProxy and ClearSystemProxy
// against real macOS /usr/sbin/networksetup and proves neither invokes sudo or
// osascript (I-19 / I-26 / D-41).
func TestDarwinSystemProxyReadOnlyNoSudo(t *testing.T) {
	tmp := t.TempDir()
	marker := filepath.Join(tmp, "elevated")
	for _, tool := range []string{"sudo", "osascript"} {
		shim := filepath.Join(tmp, tool)
		body := "#!/bin/sh\necho " + tool + " >> '" + marker + "'\nexit 99\n"
		if err := os.WriteFile(shim, []byte(body), 0o755); err != nil {
			t.Fatalf("write %s shim: %v", tool, err)
		}
	}
	t.Setenv("PATH", tmp+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfg := &state.AgentConfig{
		Zone:      "mac-test.pens.example.com",
		ProxyAddr: "127.0.0.1:24444",
	}
	msg, _, err := SetSystemProxy(cfg, []*state.AgentConfig{cfg}, nil)
	if err != nil {
		t.Fatalf("SetSystemProxy returned unexpected error: %v", err)
	}
	if strings.TrimSpace(msg) == "" {
		t.Fatal("SetSystemProxy returned empty guidance")
	}
	_ = ClearSystemProxy(cfg, nil)

	if data, err := os.ReadFile(marker); err == nil {
		t.Fatalf("privilege escalation tool invoked on macOS: %s", strings.TrimSpace(string(data)))
	}
}

// TestDarwinStopOrphanAgentForDir exercises StopOrphanAgentForDir against real
// macOS /bin/ps by spawning an orphan-like `hogman-orphan agent <dir>` child
// and verifying only that matching process is terminated (I-19).
func TestDarwinStopOrphanAgentForDir(t *testing.T) {
	if os.Getenv("HOGMAN_TEST_ORPHAN_SLEEP") == "1" {
		time.Sleep(30 * time.Second)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	tmp := t.TempDir()
	// Resolve symlinks (macOS /var -> /private/var) so cleanDir matches ps argv.
	if realTmp, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = realTmp
	}
	fakeBin := filepath.Join(tmp, "hogman-orphan")
	if err := os.Symlink(exe, fakeBin); err != nil {
		t.Fatalf("symlink test binary: %v", err)
	}

	targetDir := filepath.Join(tmp, "pen-a")
	otherDir := filepath.Join(tmp, "pen-b")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	spawn := func(dir string) *exec.Cmd {
		cmd := exec.Command(fakeBin, "-test.run=^TestDarwinStopOrphanAgentForDir$", "agent", dir)
		cmd.Env = append(os.Environ(), "HOGMAN_TEST_ORPHAN_SLEEP=1")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child for %s: %v", dir, err)
		}
		return cmd
	}

	targetCmd := spawn(targetDir)
	defer func() {
		_ = targetCmd.Process.Kill()
		_ = targetCmd.Wait()
	}()
	otherCmd := spawn(otherDir)
	defer func() {
		_ = otherCmd.Process.Kill()
		_ = otherCmd.Wait()
	}()

	// Wait briefly so ps sees both child processes.
	time.Sleep(150 * time.Millisecond)

	StopOrphanAgentForDir(targetDir)

	done := make(chan error, 1)
	go func() { done <- targetCmd.Wait() }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatalf("StopOrphanAgentForDir did not terminate matching child pid %d", targetCmd.Process.Pid)
	}

	if err := otherCmd.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("StopOrphanAgentForDir unexpectedly stopped unrelated child pid %d: %v", otherCmd.Process.Pid, err)
	}
}
