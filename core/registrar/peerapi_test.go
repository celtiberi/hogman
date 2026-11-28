package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature/buildfeatures"
)

func TestPeerAPIServerDisabled(t *testing.T) {
	if buildfeatures.HasPeerAPIServer {
		t.Fatal("HasPeerAPIServer must be false (build with -tags ts_omit_peerapiserver)")
	}
}

func TestRequiredBuildFeaturesEnabled(t *testing.T) {
	if !buildfeatures.HasBakedRoots {
		t.Fatal("HasBakedRoots must remain true (never add ts_omit_bakedroots)")
	}
	if !buildfeatures.HasACME {
		t.Fatal("HasACME must remain true (never add ts_omit_acme)")
	}
}

func parseTagsCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func TestBuildScriptsTagParity(t *testing.T) {
	dfBytes, err := os.ReadFile("Dockerfile")
	if os.IsNotExist(err) {
		t.Skip("Dockerfile absent in isolated container build context")
	}
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dfRe := regexp.MustCompile(`GOFLAGS="-tags=([^"\s]+)`)
	dfMatch := dfRe.FindSubmatch(dfBytes)
	if len(dfMatch) != 2 {
		t.Fatal("could not locate -tags= in core/registrar/Dockerfile")
	}
	dfTags := parseTagsCSV(string(dfMatch[1]))

	checkTags := func(source string, tags []string) {
		t.Helper()
		if !slices.Contains(tags, "ts_omit_peerapiserver") {
			t.Errorf("%s missing required tag ts_omit_peerapiserver", source)
		}
		for _, forbidden := range []string{"ts_omit_bakedroots", "ts_omit_acme"} {
			if slices.Contains(tags, forbidden) {
				t.Errorf("%s must not include forbidden tag %s", source, forbidden)
			}
		}
	}
	checkTags("core/registrar/Dockerfile", dfTags)

	// deploy/build-bins.sh sits at ../../deploy/build-bins.sh in repo checkouts
	// (absent inside isolated Docker build contexts of core/registrar alone).
	binsPath := filepath.Join("..", "..", "deploy", "build-bins.sh")
	binsBytes, err := os.ReadFile(binsPath)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("read %s: %v", binsPath, err)
	}
	binsRe := regexp.MustCompile(`REGISTRAR_TS_TAGS="([^"]+)"`)
	binsMatch := binsRe.FindSubmatch(binsBytes)
	if len(binsMatch) != 2 {
		t.Fatalf("could not locate REGISTRAR_TS_TAGS in %s", binsPath)
	}
	binsTags := parseTagsCSV(string(binsMatch[1]))
	checkTags(binsPath, binsTags)

	if !slices.Equal(dfTags, binsTags) {
		t.Fatalf("ts_omit tag drift between Dockerfile (%d tags) and deploy/build-bins.sh (%d tags)", len(dfTags), len(binsTags))
	}
}
