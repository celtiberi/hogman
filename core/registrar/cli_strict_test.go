package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"hogman/registrar/internal/registrar"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return out, runErr
}

// TestCLIStrictFlagsAndArgsI75 ensures every registrar CLI subcommand rejects
// unknown flags, missing flag values, and unexpected extra positional arguments
// with KindInvalid (non-zero exit) instead of silently ignoring them (I-75).
func TestCLIStrictFlagsAndArgsI75(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cliActor, "alice", "owner"); err != nil {
		t.Fatal(err)
	}

	badCases := [][]string{
		// Unknown flags anywhere on any command.
		{"member", "list", "--bogus"},
		{"member", "list", "--bogus=1"},
		{"member", "add", "bob", "--bogus", "1"},
		{"member", "add", "bob", "--ttl", "1h"},
		{"member", "suspend", "alice", "--role", "owner"},
		{"member", "resume", "alice", "--note", "hi"},
		{"member", "kick", "alice", "--bogus"},
		{"member", "role", "alice", "owner", "--role", "admin"},
		{"invite", "create", "--bogus"},
		{"invite", "create", "--replace-open"},
		{"invite", "list", "--json"},
		{"invite", "revoke", "1", "--ttl", "1h"},
		{"device", "key", "alice", "personal", "--bogus"},
		{"device", "key", "alice", "personal", "--bogus", "1"},
		{"device", "key", "alice", "personal", "--json"},
		{"device", "keys", "--bogus"},
		{"device", "keys", "--ttl", "1h"},
		{"device", "keys", "--json=maybe"},
		{"device", "list", "--json"},
		{"device", "rm", "1", "--replace-open"},
		{"name", "list", "--note", "x"},
		{"name", "claim", "alice", "blog", "1", "--role", "owner"},
		{"name", "release", "blog", "--note", "x"},
		{"audit", "--bogus"},
		{"audit", "10", "--json"},
		{"sync", "--bogus"},
		{"sync", "--replace-open"},
		{"sync", "--accept-drift=maybe"},
		{"member", "list", "--accept-drift"},

		// Missing values on value flags.
		{"member", "add", "bob", "--role"},
		{"invite", "create", "--ttl"},
		{"invite", "create", "--note"},
		{"device", "key", "alice", "personal", "--ttl"},
		{"name", "claim", "alice", "blog", "1", "--note"},

		// Unexpected extra positional arguments (and single-dash flags).
		{"member", "list", "extra"},
		{"member", "list", "-x"},
		{"member", "add", "bob", "extra"},
		{"member", "resume", "alice", "extra"},
		{"member", "role", "alice", "owner", "extra"},
		{"invite", "create", "extra"},
		{"invite", "list", "extra"},
		{"invite", "revoke", "1", "extra"},
		{"device", "key", "alice", "personal", "extra"},
		{"device", "key", "alice", "personal", "-ttl", "168h"},
		{"device", "keys", "extra"},
		{"device", "list", "extra"},
		{"device", "rm", "1", "extra"},
		{"name", "list", "extra"},
		{"name", "claim", "alice", "blog", "1", "extra"},
		{"name", "release", "blog", "extra"},
		{"audit", "10", "extra"},
		{"sync", "extra"},
	}

	for _, args := range badCases {
		err := cli(ctx, e.svc, args)
		var de *registrar.Error
		if !errors.As(err, &de) || de.Kind != registrar.KindInvalid {
			t.Errorf("cli(%v) = %v, want KindInvalid", args, err)
		}
	}

	// Top-level commands in run() also reject extra args with exit code 1.
	for _, topArgs := range [][]string{
		{"health", "extra"},
		{"derp-map", "extra"},
		{"serve", "--bogus"},
		{"gate-cert", "extra"},
	} {
		if code := run(topArgs); code == 0 {
			t.Errorf("run(%v) exited 0, want non-zero", topArgs)
		}
	}
}

// TestCLIDeviceKeysJSONI75 verifies `registrar device keys --json` reports only
// metadata (no key secrets) and reflects `--replace-open` revoking older open keys.
func TestCLIDeviceKeysJSONI75(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	cliActor := registrar.Actor{CLI: true}
	if _, err := e.svc.AddMember(ctx, cliActor, "alice", "owner"); err != nil {
		t.Fatal(err)
	}

	// Empty state returns [] (not null).
	out, err := captureStdout(t, func() error {
		return cli(ctx, e.svc, []string{"device", "keys", "--json"})
	})
	if err != nil {
		t.Fatalf("device keys --json (empty): %v", err)
	}
	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("empty device keys --json = %q, want []", strings.TrimSpace(out))
	}

	// Mint key #1 (168h), then key #2 without replace-open -> 2 open keys.
	key1, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{TTL: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	key2, _, err := e.svc.IssueDeviceKeyWithOptions(ctx, cliActor, "alice", "personal", registrar.DeviceKeyOptions{TTL: 168 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	out, err = captureStdout(t, func() error {
		return cli(ctx, e.svc, []string{"device", "keys", "--json"})
	})
	if err != nil {
		t.Fatalf("device keys --json (2 keys): %v", err)
	}
	if strings.Contains(out, key1) || strings.Contains(out, key2) {
		t.Fatalf("device keys --json leaked raw key secret in output: %s", out)
	}
	var keys []registrar.PendingDeviceKey
	if err := json.Unmarshal([]byte(out), &keys); err != nil {
		t.Fatalf("unmarshal device keys json: %v (%s)", err, out)
	}
	if len(keys) != 2 {
		t.Fatalf("open keys len = %d, want 2: %+v", len(keys), keys)
	}

	// Reissue via CLI with --ttl 168h --replace-open -> exactly 1 open key remains.
	if _, err := captureStdout(t, func() error {
		return cli(ctx, e.svc, []string{"device", "key", "alice", "personal", "--ttl", "168h", "--replace-open"})
	}); err != nil {
		t.Fatalf("device key --replace-open: %v", err)
	}
	out, err = captureStdout(t, func() error {
		return cli(ctx, e.svc, []string{"device", "keys", "--json"})
	})
	if err != nil {
		t.Fatalf("device keys --json (after replace): %v", err)
	}
	keys = nil
	if err := json.Unmarshal([]byte(out), &keys); err != nil {
		t.Fatalf("unmarshal after replace: %v (%s)", err, out)
	}
	if len(keys) != 1 {
		t.Fatalf("open keys after --replace-open = %d, want 1: %+v", len(keys), keys)
	}
	if keys[0].Member != "alice" || keys[0].Kind != "personal" {
		t.Fatalf("unexpected open key metadata: %+v", keys[0])
	}
	rem := time.Until(time.Unix(keys[0].ExpiresAt, 0))
	if rem < 166*time.Hour || rem > 170*time.Hour {
		t.Fatalf("remaining TTL = %v, want ~168h", rem)
	}

	// Table format works too.
	tblOut, err := captureStdout(t, func() error {
		return cli(ctx, e.svc, []string{"device", "keys"})
	})
	if err != nil {
		t.Fatalf("device keys (table): %v", err)
	}
	if !strings.Contains(tblOut, "ID") || !strings.Contains(tblOut, "alice") || !strings.Contains(tblOut, "personal") {
		t.Fatalf("unexpected device keys table:\n%s", tblOut)
	}
}
