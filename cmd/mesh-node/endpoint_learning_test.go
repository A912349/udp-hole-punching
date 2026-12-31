package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

// benchFrame wires two bench nodes and returns helpers that produce valid
// fast frames from node a and hand them to node b's fast() with a chosen
// source address. Frame buffers stay below maxFastFrame so that when delivery
// hands one to the delivery queue, returnFrame's cap guard keeps the test's
// own buffers out of the shared pool and they remain valid for reuse.
func benchFrame(t *testing.T) (a, b *node, mkFrame func(seq int) []byte, deliver func(frame []byte, from *net.UDPAddr) bool) {
	t.Helper()
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	connA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connA.Close() })
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connB.Close() })
	a = newBenchNode(idA, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), connA)
	b = newBenchNode(idB, &benchTUN{}, netip.MustParseAddr("10.77.0.6"), connB)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	wireNodes(ctx, a, b, connA.LocalAddr().(*net.UDPAddr), connB.LocalAddr().(*net.UDPAddr))

	payload := make([]byte, 200)
	payload[0] = 0x45
	copy(payload[12:16], []byte{10, 77, 0, 5})
	copy(payload[16:20], []byte{10, 77, 0, 6})

	mkFrame = func(seq int) []byte {
		// sendIP without a send queue writes straight to connB. The frame is
		// small (277 bytes), well under maxFastFrame.
		payload[20] = byte(seq >> 24)
		payload[21] = byte(seq >> 16)
		payload[22] = byte(seq >> 8)
		payload[23] = byte(seq)
		if !a.sendIP(idB.ID, payload) {
			t.Fatalf("sendIP seq %d failed", seq)
		}
		connB.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 300)
		size, _, err := connB.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read frame seq %d: %v", seq, err)
		}
		return buf[:size]
	}
	deliver = func(frame []byte, from *net.UDPAddr) bool {
		return b.fast(frame, from)
	}
	_ = idA
	return a, b, mkFrame, deliver
}

// TestFastPathLearnsNewSourceAddr verifies mobile recovery on the data path:
// the first authenticated frame from a peer's new address re-routes the send
// target immediately, and a repeat from the same address is a lock-free
// no-op that does not refresh the peer state.
func TestFastPathLearnsNewSourceAddr(t *testing.T) {
	a, b, mkFrame, deliver := benchFrame(t)
	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	addrOld, _ := b.neighbors[a.id.ID].last.(*net.UDPAddr) // wireNodes set it to connA's address
	if addrOld == nil {
		t.Fatal("peer has no observed address")
	}
	addrNew := conn2.LocalAddr().(*net.UDPAddr)

	// First frame from the known address: fills the cache, no re-route.
	frame1 := mkFrame(1)
	deliver(frame1, addrOld)
	if got := b.neighbors[a.id.ID].last.String(); got != addrOld.String() {
		t.Fatalf("known address re-routed the peer: %s", got)
	}

	// Frame from a new address: the send target must follow at once.
	frame2 := mkFrame(2)
	deliver(frame2, addrNew)
	if got := b.neighbors[a.id.ID].last.String(); got != addrNew.String() {
		t.Fatalf("new source address not learned: last = %s, want %s", got, addrNew)
	}
	lastRXAfterLearn := b.neighbors[a.id.ID].lastRX

	// Repeat from the same new address (fresh frame, same address): the cache
	// hit must skip touch(), so lastRX must not move.
	frame3 := mkFrame(3)
	deliver(frame3, addrNew)
	if !b.neighbors[a.id.ID].lastRX.Equal(lastRXAfterLearn) {
		t.Fatal("cache hit re-ran touch(): lastRX moved")
	}
	if got := b.neighbors[a.id.ID].last.String(); got != addrNew.String() {
		t.Fatalf("repeat frame re-routed: last = %s", got)
	}
}

// TestFastPathNoLearningOnRelay verifies a relayed frame (TTL already
// decremented) does not re-route: its source address belongs to the superpeer,
// not to the original sender.
func TestFastPathNoLearningOnRelay(t *testing.T) {
	a, b, mkFrame, deliver := benchFrame(t)
	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	addrRelay := conn2.LocalAddr().(*net.UDPAddr)
	peerID := a.id.ID
	peerBefore := b.neighbors[peerID].last.String()

	frame := mkFrame(1)
	frame[4] = protocol.DefaultTTL - 1 // simulate one relay hop
	deliver(frame, addrRelay)
	if got := b.neighbors[peerID].last.String(); got != peerBefore {
		t.Fatalf("relay frame re-routed the peer to %s, want %s", got, peerBefore)
	}
}

// TestFastPathNoLearningOnBadAuth verifies an unauthenticated frame never
// re-routes the peer, even from a brand-new address.
func TestFastPathNoLearningOnBadAuth(t *testing.T) {
	a, b, mkFrame, deliver := benchFrame(t)
	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	addrFake := conn2.LocalAddr().(*net.UDPAddr)
	peerID := a.id.ID
	before := b.neighbors[peerID].last.String()

	frame := mkFrame(1)
	frame[len(frame)-1] ^= 0xFF // corrupt the auth tag
	if deliver(frame, addrFake) {
		t.Fatal("corrupt frame accepted")
	}
	if got := b.neighbors[peerID].last.String(); got != before {
		t.Fatalf("unauthenticated frame re-routed the peer: %s", got)
	}
}

// TestFastPathNoLearningOnDuplicate verifies a replayed frame (duplicate
// packet ID) is dropped by dedup before the learning step, so a duplicate
// cannot re-route the peer to an attacker-chosen address.
func TestFastPathNoLearningOnDuplicate(t *testing.T) {
	a, b, mkFrame, deliver := benchFrame(t)
	conn2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	addr2 := conn2.LocalAddr().(*net.UDPAddr)
	addr1, _ := b.neighbors[a.id.ID].last.(*net.UDPAddr)
	peerID := a.id.ID

	frame := mkFrame(1)
	pristine := append([]byte(nil), frame...) // keep an undecrypted copy
	deliver(frame, addr2)                     // learns addr2 (decrypts in place)
	if got := b.neighbors[peerID].last.String(); got != addr2.String() {
		t.Fatalf("first frame did not learn: %s", got)
	}
	// Replay the pristine frame from addr1: dedup must reject it after the
	// (successful) open but before the learning step, so the peer stays on
	// addr2.
	deliver(pristine, addr1)
	if got := b.neighbors[peerID].last.String(); got != addr2.String() {
		t.Fatalf("duplicate frame re-routed the peer to %s", got)
	}
	_ = addr1
}
