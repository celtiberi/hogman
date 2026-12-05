//go:build !ts_omit_peerapiserver

package main

// Hogman Mobile must always be built with -tags ts_omit_peerapiserver so
// embedded Tailscale never opens a PeerAPI TCP listener or bypasses the
// WireGuard packet filter.
var _ = hogmanMobileMustBuildWith_ts_omit_peerapiserver
