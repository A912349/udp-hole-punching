package main

import (
	"net/netip"
	"testing"

	"home-udp-mesh/internal/protocol"
)

// peerCrypto must tolerate a sharedKeys entry whose peer has disappeared from
// the directory. The cache-hit branch dereferenced p.Public before the p == nil
// check, so a stale cache entry for a removed (or re-registered) peer panicked
// the whole node mid-encode -- observed as a SIGSEGV on two production nodes
// during a throughput test. The lookup must return the "unknown peer" error
// instead.
func TestPeerCryptoStaleCacheNilPeer(t *testing.T) {
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := newBenchNode(id, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), nil)
	n.sharedKeys["ghost"] = cachedKey{public: "stale-public"}

	if _, _, err := n.peerCrypto("ghost"); err == nil {
		t.Fatal("expected unknown-peer error, got nil")
	}
}
