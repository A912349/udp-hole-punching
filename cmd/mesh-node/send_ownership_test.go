package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"home-udp-mesh/internal/protocol"
)

// TestSendIPQueuedFrameOwnership verifies the owned-frame send path end to
// end: sendIP takes a framePool buffer, hands it to the UDP send queue without
// a copy, and the sender returns it to the pool after writing. Buffer aliasing
// (a double return, or two queue entries sharing one buffer) would corrupt or
// duplicate frame content, so every datagram carries a distinct sequence and
// the receiver opens each one and checks it arrived exactly once.
func TestSendIPQueuedFrameOwnership(t *testing.T) {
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
	defer connA.Close()
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	configureUDPSocket(connA)
	configureUDPSocket(connB)

	a := newBenchNode(idA, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), connA)
	b := newBenchNode(idB, &benchTUN{}, netip.MustParseAddr("10.77.0.6"), connB)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wireNodes(ctx, a, b, connA.LocalAddr().(*net.UDPAddr), connB.LocalAddr().(*net.UDPAddr))
	// Give the sender the real queued path instead of the bench's direct write.
	a.startUDPSender(ctx)

	openKey := b.sharedKeys[idA.ID].aead
	openAAD := []byte(idA.ID + ":" + idB.ID)

	payload := make([]byte, maxTUN)
	payload[0] = 0x45
	copy(payload[12:16], []byte{10, 77, 0, 5})
	copy(payload[16:20], []byte{10, 77, 0, 6})

	const packets = 512
	sent := 0
	for i := 0; i < packets; i++ {
		binary.BigEndian.PutUint32(payload[20:24], uint32(i))
		if a.sendIP(idB.ID, payload) {
			sent++
		}
	}
	if sent != packets {
		t.Fatalf("sendIP dropped %d of %d queued frames", packets-sent, packets)
	}

	seen := make(map[int]int, packets)
	buf := make([]byte, 65536)
	deadline := time.Now().Add(10 * time.Second)
	for len(seen) < sent && time.Now().Before(deadline) {
		connB.SetReadDeadline(time.Now().Add(2 * time.Second))
		size, _, err := connB.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if size != maxFastFrame {
			t.Fatalf("frame size = %d, want %d", size, maxFastFrame)
		}
		// The wire layout is the nonce immediately followed by ciphertext+tag,
		// and the AAD is the open AAD plus the 12-byte packet ID (see fastAAD).
		// sealed must be bounded by size: the read buffer is 64 KiB and the
		// region past the frame is stale data, not part of the ciphertext.
		var aad [77]byte
		plain, err := protocol.OpenBytesWithAEAD(openKey, buf[fastHeader:size], fastAAD(aad[:0], openAAD, buf[37:49]))
		if err != nil {
			t.Fatalf("open failed: %v", err)
		}
		// The sealed plaintext is the 12-byte fragment header plus the IP
		// packet, so the sequence written at payload[20:24] lands at plain[32:36].
		if len(plain) < 36 {
			t.Fatalf("opened frame too short: %d", len(plain))
		}
		seq := int(binary.BigEndian.Uint32(plain[32:36]))
		seen[seq]++
	}
	if len(seen) != sent {
		t.Fatalf("received %d distinct frames, want %d", len(seen), sent)
	}
	for seq, count := range seen {
		if count != 1 {
			t.Fatalf("frame %d arrived %d times: buffers are aliased", seq, count)
		}
	}

	// After every buffer has cycled back through the pool, the next send must
	// still produce a correct frame: a corrupted or double-returned pool buffer
	// would surface here as a broken or missequenced frame.
	binary.BigEndian.PutUint32(payload[20:24], uint32(packets))
	if !a.sendIP(idB.ID, payload) {
		t.Fatal("post-cycle send failed")
	}
	connB.SetReadDeadline(time.Now().Add(5 * time.Second))
	size, _, err := connB.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("post-cycle frame not received: %v", err)
	}
	if size != maxFastFrame {
		t.Fatalf("post-cycle frame size = %d, want %d", size, maxFastFrame)
	}
	var aad [77]byte
	plain, err := protocol.OpenBytesWithAEAD(openKey, buf[fastHeader:size], fastAAD(aad[:0], openAAD, buf[37:49]))
	if err != nil {
		t.Fatalf("post-cycle open failed: %v", err)
	}
	if got := binary.BigEndian.Uint32(plain[32:36]); got != uint32(packets) {
		t.Fatalf("post-cycle frame content corrupted: seq = %d, want %d", got, packets)
	}
}

// TestDeliverDropKeepsBufferOwned verifies the receive-side ownership contract:
// when deliverPacket drops a packet (its queue is full), the fast() chain
// reports failure and the fast worker returns the frame buffer exactly once.
// If the drop path also returned the buffer, the pool would hold it twice and
// two later Gets could hand out the same array to two different frames. The
// test drives many drop cycles through the real fast() path and then drains
// the pool, failing if any buffer array is ever handed out twice.
func TestDeliverDropKeepsBufferOwned(t *testing.T) {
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
	defer connA.Close()
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	configureUDPSocket(connA)
	configureUDPSocket(connB)

	a := newBenchNode(idA, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), connA)
	b := newBenchNode(idB, &benchTUN{}, netip.MustParseAddr("10.77.0.6"), connB)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wireNodes(ctx, a, b, connA.LocalAddr().(*net.UDPAddr), connB.LocalAddr().(*net.UDPAddr))
	a.startUDPSender(ctx)
	// Swap in an unread unbuffered queue so every delivery hits the
	// queue-full drop path in deliverPacket.
	b.deliverQueues = []chan deliverFrame{make(chan deliverFrame)}

	payload := make([]byte, maxTUN)
	payload[0] = 0x45
	copy(payload[12:16], []byte{10, 77, 0, 5})
	copy(payload[16:20], []byte{10, 77, 0, 6})
	addrA := connA.LocalAddr().(*net.UDPAddr)

	const cycles = 256
	for i := 0; i < cycles; i++ {
		binary.BigEndian.PutUint32(payload[20:24], uint32(i))
		if !a.sendIP(idB.ID, payload) {
			t.Fatalf("send %d failed", i)
		}
		connB.SetReadDeadline(time.Now().Add(5 * time.Second))
		frame := b.framePool.Get().([]byte)
		size, _, err := connB.ReadFromUDP(frame)
		if err != nil || size != maxFastFrame {
			b.returnFrame(frame)
			t.Fatalf("cycle %d: read = %d, err = %v", i, size, err)
		}
		// Mirror the fast worker's consumption contract exactly: on failure
		// the worker returns the frame; on success the delivery queue owns it.
		if b.fast(frame, addrA) {
			t.Fatalf("cycle %d: delivery was not dropped", i)
		}
		b.returnFrame(frame)
	}

	// Drain the pool without returning anything: every buffer must be unique.
	// A buffer that was returned twice would surface here as a duplicate.
	buffers := make([][]byte, 0, 2*cycles)
	for j := 0; j < 2*cycles; j++ {
		buffers = append(buffers, b.framePool.Get().([]byte))
	}
	seen := make(map[uintptr]bool, len(buffers))
	for _, buf := range buffers {
		p := uintptr(unsafe.Pointer(unsafe.SliceData(buf)))
		if seen[p] {
			t.Fatalf("pool handed out the same buffer array twice: a frame was returned twice")
		}
		seen[p] = true
	}
}
