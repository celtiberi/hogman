package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"hogman/join/internal/link"
	"hogman/join/internal/penapi"
	"hogman/join/internal/share"
	"hogman/join/internal/ui"
)

func TestPenCodeCLIRejectsShare(t *testing.T) {
	// `hogman share` and `hogman share --private-name` must refuse pen codes
	// immediately with an actionable message pointing to server setup links.
	cases := [][]string{
		{"share", "blog", "8080", "bobo/k7m4-p9x2-q3w8"},
		{"share", "blog", "8080", "https://bobo.gate.example.com/join#c=k7m4-p9x2-q3w8"},
		{"share", "--private-name", "8080", "bobo/k7m4-p9x2-q3w8"},
	}
	for _, args := range cases {
		var out bytes.Buffer
		u := &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out}
		h := cliHandlers{
			ui:     u,
			out:    &out,
			errOut: &out,
			shareStart: func(name, target, rawLink string, o options) error {
				return share.Start(name, target, rawLink, share.StartOptions{
					Pen:         o.pen,
					PrivateName: o.privateName,
				}, u, nil)
			},
		}
		cmd := newRootCmd(h)
		cmd.SetArgs(args)
		err := cmd.Execute()
		if err == nil {
			t.Fatalf("hogman %v succeeded, want pen-code refusal", args)
		}
		if !strings.Contains(err.Error(), "pen code") || !strings.Contains(err.Error(), "Add a site") {
			t.Fatalf("hogman %v error = %q, want pen-code + Add a site guidance", args, err.Error())
		}
	}
}

func TestPenCodeTopLevelDispatchAndFlags(t *testing.T) {
	// Verify both `hogman <pen/code>` and `hogman join <pen/code>` dispatch into
	// the join handler with `--yes` and `--gate-domain` preserved.
	for _, tc := range []struct {
		name     string
		args     []string
		wantRaw  string
		wantYes  bool
		wantGate string
	}{
		{
			name:     "top-level bare pen code",
			args:     []string{"--yes", "--gate-domain", "gate.staging.example", "bobo/k7m4-p9x2-q3w8"},
			wantRaw:  "bobo/k7m4-p9x2-q3w8",
			wantYes:  true,
			wantGate: "gate.staging.example",
		},
		{
			name:    "top-level explicit host pen code",
			args:    []string{"staging.example.com:8443/k7m4-p9x2-q3w8"},
			wantRaw: "staging.example.com:8443/k7m4-p9x2-q3w8",
		},
		{
			name:    "explicit join subcommand with pen code",
			args:    []string{"join", "bobo/k7m4-p9x2-q3w8", "--yes"},
			wantRaw: "bobo/k7m4-p9x2-q3w8",
			wantYes: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotRaw string
			var gotOpts options
			var called bool
			var out bytes.Buffer
			h := cliHandlers{
				ui:     &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out},
				out:    &out,
				errOut: &out,
				join: func(raw string, o options) error {
					called = true
					gotRaw = raw
					gotOpts = o
					return nil
				},
			}
			cmd := newRootCmd(h)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("Execute(%v): %v", tc.args, err)
			}
			if !called || gotRaw != tc.wantRaw || gotOpts.yes != tc.wantYes || gotOpts.gateDomain != tc.wantGate {
				t.Fatalf("called=%v raw=%q opts={yes:%v gate:%q}, want raw=%q yes=%v gate=%q",
					called, gotRaw, gotOpts.yes, gotOpts.gateDomain, tc.wantRaw, tc.wantYes, tc.wantGate)
			}
		})
	}

	// Non-pen-code unknown single arg must still error as unknown command.
	var out bytes.Buffer
	cmd := newRootCmd(cliHandlers{ui: &ui.UI{In: strings.NewReader(""), Out: &out, Err: &out}, out: &out, errOut: &out})
	cmd.SetArgs([]string{"notacommand"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("unknown arg err = %v, want unknown command", err)
	}
}

func TestRedeemWithHandleNetworkFullDoesNotLoopAndHandleTakenHintsAddDevice(t *testing.T) {
	t.Run("network_full exits immediately without re-prompting", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "this network cannot accept new members right now",
				"code":  "network_full",
			})
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		var out bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader("alice\nbob\n"),
			Out:          &out,
			Err:          &out,
			IsTerminalFn: func() bool { return true },
		}
		l := &link.Link{Host: host, InviteToken: "hmp_k7m4p9x2q3w8", IsPenCode: true}
		_, err := redeemWithHandle(srv.Client(), l, "https://home.bobo.pens.hogman.test", options{}, u)
		if err == nil {
			t.Fatal("expected error on 409 network_full")
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1 (must not re-prompt loop on network_full)", attempts.Load())
		}
		if !strings.Contains(err.Error(), "cannot accept new members") {
			t.Fatalf("err = %q, want network_full message", err.Error())
		}
	})

	t.Run("handle_taken prints Add a device hint and re-prompts cleanly", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": `handle "alice" is already taken`,
					"code":  "handle_taken",
				})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(penapi.Enrolment{
				Handle:  "alice2",
				AuthKey: "hskey-auth-test",
			})
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		var out bytes.Buffer
		u := &ui.UI{
			In:           strings.NewReader("alice\nalice2\n"),
			Out:          &out,
			Err:          &out,
			IsTerminalFn: func() bool { return true },
		}
		l := &link.Link{Host: host, InviteToken: "hmp_k7m4p9x2q3w8", IsPenCode: true}
		en, err := redeemWithHandle(srv.Client(), l, "https://home.bobo.pens.hogman.test", options{}, u)
		if err != nil {
			t.Fatalf("redeemWithHandle second attempt failed: %v", err)
		}
		if en.Handle != "alice2" || attempts.Load() != 2 {
			t.Fatalf("en=%+v attempts=%d", en, attempts.Load())
		}
		if !strings.Contains(out.String(), "Add a device") || !strings.Contains(out.String(), "https://home.bobo.pens.hogman.test") {
			t.Fatalf("output missing Add a device + portal hint:\n%s", out.String())
		}
	})

	t.Run("pen code interactive confirm aborts when user declines", func(t *testing.T) {
		var out bytes.Buffer
		u := &ui.UI{In: strings.NewReader("n\n"), Out: &out, Err: &out}
		if u.Confirm("  Join bobo.pens.hogman.test via bobo.gate.hogman.test?") {
			t.Fatal("expected Confirm to return false on 'n'")
		}
		uYes := &ui.UI{In: strings.NewReader("y\n"), Out: &out, Err: &out}
		if !uYes.Confirm("  Join bobo.pens.hogman.test via bobo.gate.hogman.test?") {
			t.Fatal("expected Confirm to return true on 'y'")
		}
	})
}
