//go:build ts_omit_bakedroots

package main

// Registrar connects to external ACME and control endpoints using Tailscale's
// baked root certificates as fallback; never build with ts_omit_bakedroots.
var _ = registrarMustNotBuildWith_ts_omit_bakedroots
