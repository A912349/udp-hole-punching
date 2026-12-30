package main

import (
	"net/netip"
	"testing"

	"home-udp-mesh/internal/protocol"
)

// newAesTestNode builds a bench node wired to a single peer idB so peerCrypto
// can derive session keys against it. The caller controls n.peerAES[idB.ID].
func newAesTestNode(t *testing.T) (*node, *protocol.Identity) {
	t.Helper()
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	a := newBenchNode(idA, &benchTUN{}, netip.MustParseAddr("192.0.2.5"), nil)
	a.dir[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}
	return a, idB
}

// TestPeerCryptoSelectsSuiteByCapability verifies the data-plane suite is chosen
// symmetrically: AES-GCM only when BOTH this node and the peer have hardware
// AES; ChaCha20-Poly1305 otherwise. It also round-trips the derived AEAD so a
// mis-wired suite cannot pass silently.
func TestPeerCryptoSelectsSuiteByCapability(t *testing.T) {
	a, idB := newAesTestNode(t)

	origHW := hwAES
	t.Cleanup(func() { hwAES = origHW })

	tests := []struct {
		name      string
		hw        bool
		peerAES   bool
		wantSuite protocol.Suite
	}{
		{"both hardware AES -> AES-GCM", true, true, protocol.SuiteAESGCM},
		{"peer without hardware AES -> ChaCha", true, false, protocol.SuiteChaCha},
		{"self without hardware AES -> ChaCha", false, true, protocol.SuiteChaCha},
		{"neither -> ChaCha", false, false, protocol.SuiteChaCha},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hwAES = tc.hw
			a.peerAES[idB.ID] = tc.peerAES
			delete(a.sharedKeys, idB.ID) // force re-derivation with the new capability

			cached, p, err := a.peerCrypto(idB.ID)
			if err != nil {
				t.Fatal(err)
			}
			if p == nil {
				t.Fatal("nil peer returned")
			}
			if cached.suite != tc.wantSuite {
				t.Errorf("suite = %v, want %v", cached.suite, tc.wantSuite)
			}
			if cached.aead == nil {
				t.Fatal("nil AEAD")
			}
			// The negotiated AEAD must round-trip under the peer's AAD.
			nonce := make([]byte, cached.aead.NonceSize())
			msg := []byte("suite round-trip")
			sealed := cached.aead.Seal(nil, nonce, msg, cached.sealAAD)
			got, err := cached.aead.Open(nil, nonce, sealed, cached.sealAAD)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if string(got) != string(msg) {
				t.Error("round-trip mismatch")
			}
		})
	}
}

// TestSetPeerAesCapableInvalidatesSuite verifies that flipping a peer's AES
// capability drops the cached AEAD (so the next peerCrypto re-derives with the
// new suite). Without this, a peer upgrading mid-session would keep talking
// with the stale cipher until the cache entry expired.
func TestSetPeerAesCapableInvalidatesSuite(t *testing.T) {
	a, idB := newAesTestNode(t)

	origHW := hwAES
	t.Cleanup(func() { hwAES = origHW })
	hwAES = true // make the capability actually flip the negotiated suite

	// Prime the cache while the peer's AES capability is unknown (ChaCha).
	if _, _, err := a.peerCrypto(idB.ID); err != nil {
		t.Fatal(err)
	}
	if s := a.sharedKeys[idB.ID].suite; s != protocol.SuiteChaCha {
		t.Fatalf("initial suite = %v, want ChaCha", s)
	}

	// Peer advertises hardware AES -> the cached entry must be dropped and the
	// next derivation must pick AES-GCM.
	a.setPeerAesCapable(idB.ID, true)
	if _, ok := a.sharedKeys[idB.ID]; ok {
		t.Error("sharedKeys entry not dropped after capability flip")
	}
	cached, _, err := a.peerCrypto(idB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cached.suite != protocol.SuiteAESGCM {
		t.Errorf("suite after flip = %v, want AES-GCM", cached.suite)
	}
}

// TestSetPeerAesCapableNoFlipKeepsCache verifies that recording a capability
// which does NOT change the effective suite (e.g. this node lacks hardware AES,
// so the peer flag cannot flip anything) leaves the cached AEAD intact.
func TestSetPeerAesCapableNoFlipKeepsCache(t *testing.T) {
	a, idB := newAesTestNode(t)

	origHW := hwAES
	t.Cleanup(func() { hwAES = origHW })
	hwAES = false // self lacks hardware AES: peer capability is moot

	if _, _, err := a.peerCrypto(idB.ID); err != nil {
		t.Fatal(err)
	}
	before := a.sharedKeys[idB.ID]

	a.setPeerAesCapable(idB.ID, true) // should be a no-op for the suite
	after, ok := a.sharedKeys[idB.ID]
	if !ok {
		t.Fatal("cache entry dropped even though the suite cannot change")
	}
	if after.suite != before.suite || after.aead != before.aead {
		t.Error("cache entry changed even though the effective suite is unchanged")
	}
}

// TestPayloadBoolPresence verifies the capability flag distinguishes "absent"
// from "false". A compact HELLO (fixed body, no payload) or an older peer that
// predates the flag must read as absent (present=false) so callers never
// downgrade a peer that already negotiated AES-GCM.
func TestPayloadBoolPresence(t *testing.T) {
	if v, present := payloadBool(protocol.NewPacket("HELLO", "a", "b", map[string]any{"aes": true}), "aes"); !present || !v {
		t.Errorf("aes=true: got (%v, %v), want (true, true)", v, present)
	}
	if v, present := payloadBool(protocol.NewPacket("HELLO", "a", "b", map[string]any{"aes": false}), "aes"); !present || v {
		t.Errorf("aes=false: got (%v, %v), want (false, true)", v, present)
	}
	if v, present := payloadBool(protocol.NewPacket("HELLO", "a", "b", map[string]any{"public_key": "x"}), "aes"); present || v {
		t.Errorf("aes absent: got (%v, %v), want (false, false)", v, present)
	}
	if v, present := payloadBool(protocol.NewPacket("HELLO", "a", "b", map[string]any{"aes": "yes"}), "aes"); present || v {
		t.Errorf("aes non-bool: got (%v, %v), want (false, false)", v, present)
	}
}
