package main

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

// A restarted node loses the memory-only AES capability cache. PING/PONG never
// carry the capability flag, and keepalives keep peers "usable" -- so the HELLO
// sweep must still target usable peers whose capability is unknown, otherwise
// the node seals with the fallback cipher while the peer seals with the
// negotiated one and the data path breaks silently.
func TestHelloTargetsUnknownCapabilityWhenUsable(t *testing.T) {
	n := arqTestNode(t)
	n.peerAES = map[string]bool{}
	n.neighbors = map[string]*peer{}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	key := idB.ID
	n.neighbors[key] = &peer{
		ID:       key,
		Endpoint: "5.6.7.8:9999",
		last:     &net.UDPAddr{IP: net.IPv4(192, 168, 1, 5), Port: 1234},
		lastRX:   time.Now(),
	}

	// Usable peer, capability unknown -> targeted (the restart case).
	targets := n.helloTargets(time.Now())
	if len(targets) != 1 || targets[0].id != key {
		t.Fatalf("usable peer with unknown AES capability must be HELLO-targeted, got %+v", targets)
	}

	// Capability known -> healthy peer skipped (steady state, no extra traffic).
	n.peerAES[key] = false
	if targets := n.helloTargets(time.Now()); len(targets) != 0 {
		t.Fatalf("usable peer with known capability must be skipped, got %+v", targets)
	}

	// Unusable peer -> always targeted, capability known or not.
	n.neighbors[key].lastRX = time.Time{}
	n.peerAES[key] = true
	if targets := n.helloTargets(time.Now()); len(targets) != 1 {
		t.Fatalf("stale peer must be HELLO-targeted, got %+v", targets)
	}
	delete(n.peerAES, key)
	if targets := n.helloTargets(time.Now()); len(targets) != 1 {
		t.Fatalf("stale peer with unknown capability must be HELLO-targeted, got %+v", targets)
	}
}

// An AEAD open failure means the endpoints disagree on the cipher suite. The
// node must forget the peer's (stale) capability so both sides fall back to
// the same cipher, and send one HELLO to re-sync -- but only on the
// known->unknown transition, so a burst of bad frames cannot storm.
func TestRenegotiateAesCapableForgetsAndResyncs(t *testing.T) {
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	n := newBenchNode(id, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), conn)
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// The envelope layer authenticates per peer, so the neighbor needs a real
	// identity in the directory for the node to resolve its MAC key.
	n.dir[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}
	n.neighbors[idB.ID] = &peer{ID: idB.ID, last: remote.LocalAddr(), lastRX: time.Now()}
	n.peerAES[idB.ID] = true
	mac := benchMACKey(t, id, idB)

	n.renegotiateAesCapable(idB.ID)
	if _, known := n.peerAES[idB.ID]; known {
		t.Fatal("decrypt failure must forget the peer's AES capability")
	}
	remote.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 4096)
	size, _, err := remote.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("renegotiate must send a HELLO to the observed address: %v", err)
	}
	var packet protocol.Packet
	var decodeErr error
	if protocol.IsCompact(buffer[:size]) {
		packet, decodeErr = protocol.DecodeCompact(buffer[:size], mac)
	} else {
		packet, decodeErr = protocol.DecodePacket(buffer[:size], mac)
	}
	if decodeErr != nil || packet.Type != "HELLO" || packet.Destination != idB.ID {
		t.Fatalf("renegotiate packet type=%q dest=%q err=%v, want HELLO to %s", packet.Type, packet.Destination, decodeErr, idB.ID)
	}

	// Second failure while the capability stays unknown: no further HELLO
	// (the periodic sweep covers it), so bad frames cannot amplify.
	n.renegotiateAesCapable(idB.ID)
	remote.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, err := remote.ReadFromUDP(buffer); err == nil {
		t.Fatal("repeat renegotiate while capability unknown must not send another HELLO")
	}
}

// A peer without a cached observed address must not panic the renegotiation
// path (nothing to send a HELLO to).
func TestRenegotiateAesCapableWithoutObservedAddress(t *testing.T) {
	n := arqTestNode(t)
	n.peerAES = map[string]bool{}
	n.neighbors = map[string]*peer{}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n.neighbors[idB.ID] = &peer{ID: idB.ID} // no last address
	n.peerAES[idB.ID] = true
	n.renegotiateAesCapable(idB.ID) // must not panic
	if _, known := n.peerAES[idB.ID]; known {
		t.Fatal("capability must be forgotten even without an observed address")
	}
}
