//go:build !race

package main

// underRace reports whether the test binary was built with the race detector.
// sync.Pool contents are not deterministic under race (GC still runs despite
// SetGCPercent(-1), and the victim cache drops early puts), so pool-drain
// assertions are skipped there; ownership accounting is always asserted.
const underRace = false
