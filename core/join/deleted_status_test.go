package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"hogman/join/internal/agent"
	"hogman/join/internal/nativehost"
	"hogman/join/internal/state"
)

func TestDeletedRunningAgentSurfacesEverywhereAndKeepsFiles(t *testing.T) {
	cfgBase := t.TempDir()
	sharesDir := t.TempDir()
	zone := "gone.pens.hogman.network"
	penDir := filepath.Join(cfgBase, zone)
	if err := os.MkdirAll(penDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pick a valid Hogman loopback port in 17000..26999 so CollectPens accepts it.
	addr, err := agent.PickLocalAddr(zone)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := &state.AgentConfig{
		Zone:        zone,
		LoginServer: "https://gone.gate.hogman.network",
		DNSServer:   "100.64.0.1",
		Hostname:    "laptop",
		ProxyAddr:   ln.Addr().String(),
	}
	if err := cfg.Save(penDir); err != nil {
		t.Fatal(err)
	}
	tok, err := state.WriteStatusToken(penDir)
	if err != nil {
		t.Fatal(err)
	}

	a := agent.New(cfg, nil)
	a.ConfigBase = cfgBase
	a.StatusToken = tok
	a.MarkDeleted(1796000000)

	srv := &http.Server{Handler: a}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 1. nativehost.CollectPens reports deleted=true, state="deleted", up=false, port=0.
	pens, _ := nativehost.CollectPens(cfgBase)
	if len(pens) != 1 {
		t.Fatalf("CollectPens = %+v, want 1 entry", pens)
	}
	if !pens[0].Deleted || pens[0].State != "deleted" || pens[0].Up || pens[0].Port != 0 {
		t.Fatalf("CollectPens[0] = %+v, want deleted=true state=deleted up=false port=0", pens[0])
	}

	// 2. hogman status reports deleted — run ~/hogman leave <zone> (and deleted:true in JSON).
	stOut := buildStatusOutput(cfgBase, sharesDir)
	if len(stOut.Pens) != 1 {
		t.Fatalf("buildStatusOutput.Pens = %+v, want 1", stOut.Pens)
	}
	wantStatus := fmt.Sprintf("deleted — run %s leave %s", cliHintBinary(runtime.GOOS), zone)
	if !stOut.Pens[0].Deleted || stOut.Pens[0].Up || stOut.Pens[0].Port != 0 || stOut.Pens[0].State != wantStatus {
		t.Fatalf("status pen = %+v, want deleted=true up=false port=0 state=%q", stOut.Pens[0], wantStatus)
	}

	// 3. hogman doctor reports warn with leave hint even when no external probe is supplied.
	rep := runDoctor(cfgBase, sharesDir, "/usr/local/bin/hogman")
	var found *doctorCheck
	for i := range rep.Checks {
		if rep.Checks[i].Name == "pen:"+zone {
			found = &rep.Checks[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("doctor missing check for pen:%s: %+v", zone, rep.Checks)
	}
	if found.Status != "warn" || !strings.Contains(found.Detail, "deleted — run 'hogman leave "+zone+"'") || found.Fix != "hogman leave "+zone {
		t.Fatalf("doctor check = %+v, want warn with leave hint", *found)
	}

	// 4. Local files stay intact.
	if _, err := os.Stat(filepath.Join(penDir, "config.json")); err != nil {
		t.Fatalf("config.json unexpectedly removed: %v", err)
	}
}
