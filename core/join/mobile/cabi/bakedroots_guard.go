//go:build ts_omit_bakedroots

package main

// Hogman Mobile relies on Tailscale's baked root certificates as fallback;
// never build with ts_omit_bakedroots.
var _ = hogmanMobileMustNotBuildWith_ts_omit_bakedroots
