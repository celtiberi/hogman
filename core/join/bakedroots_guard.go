//go:build ts_omit_bakedroots

package main

// Hogman connects to external ACME and control endpoints using Tailscale's
// baked root certificates as fallback; never build with ts_omit_bakedroots.
var _ = hogmanMustNotBuildWith_ts_omit_bakedroots
