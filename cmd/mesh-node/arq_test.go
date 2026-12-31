package main

import (
	"encoding/binary"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
	"unsafe"

	"home-udp-mesh/internal/protocol"
)

// arqTestNode builds a minimal node for pure ARQ-ring tests: an identity (for
// logf) and a working frame pool, nothing else.
//
// GC is frozen and GOMAXPROCS pinned to 1 because the tests assert on pool
// contents: sync.Pool is cleared on every GC cycle, and a buffer sitting in a
// P's private slot cannot be stolen by another P, so a migrated goroutine
// would hide returned buffers from the drain.
func arqTestNode(t *testing.T) *node {
	t.Helper()
	oldGC := debug.SetGCPercent(-1)
	oldProcs := runtime.GOMAXPROCS(1)
	t.Cleanup(func() {
		debug.SetGCPercent(oldGC)
		runtime.GOMAXPROCS(oldProcs)
	})
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := &node{id: id}
	n.framePool.New = func() any { return make([]byte, maxFastFrame) }
	return n
}

// arqFakeFrame builds a frame header-only skeleton. ARQ reads nothing but the
// packet ID (bytes 37..49) and the mutable TTL, so no crypto is needed.
func arqFakeFrame(prefix [4]byte, seq uint64) []byte {
	f := make([]byte, fastHeader+32)
	copy(f, fastMagic)
	f[4] = protocol.DefaultTTL
	copy(f[37:41], prefix[:])
	binary.BigEndian.PutUint64(f[41:49], seq)
	return f
}

// arqDrainPool empties the pool into distinct buffers (identified by their
// backing array) so tests can assert exactly-once returns. It seals the pool
// first: with New cleared, Get returns nil once the pool is empty instead of
// allocating fresh buffers and hiding the real contents.
func arqDrainPool(n *node, limit int) [][]byte {
	n.framePool.New = nil
	out := make([][]byte, 0, limit)
	for i := 0; i < limit; i++ {
		buf, ok := n.framePool.Get().([]byte)
		if !ok {
			break
		}
		out = append(out, buf)
	}
	return out
}

func arqContains(bufs [][]byte, marker byte) int {
	count := 0
	for _, b := range bufs {
		if len(b) > 0 && b[0] == marker {
			count++
		}
	}
	return count
}

// TestARQRingRegisterAck covers the retention ring lifecycle: register,
// cumulative ACK release, byte accounting and exactly-once buffer return.
func TestARQRingRegisterAck(t *testing.T) {
	n := arqTestNode(t)
	const dst = "0102030405060708090a0b0c0d0e0f10"
	total := 0
	for i := 0; i < 5; i++ {
		buf := n.framePool.Get().([]byte)[:300]
		buf[0] = byte(10 + i) // marker
		binary.BigEndian.PutUint64(buf[41:49], uint64(10+i))
		total += len(buf)
		n.arqRegister(dst, buf)
	}
	ptx := n.arqTxGet(dst)
	if ptx.count != 5 || ptx.bytes != total {
		t.Fatalf("ring state after register: count=%d bytes=%d want 5/%d", ptx.count, ptx.bytes, total)
	}
	n.arqAck(dst, 12) // releases seq 10, 11, 12
	if ptx.count != 2 || ptx.bytes != 2*300 {
		t.Fatalf("ring state after ack: count=%d bytes=%d want 2/600", ptx.count, ptx.bytes)
	}
	// ACK beyond the newest sequence plus an ACK for an unknown peer: the
	// remaining frames go, nothing panics.
	n.arqAck(dst, 100)
	n.arqAck("ffff", 100)
	if ptx.count != 0 || ptx.bytes != 0 {
		t.Fatalf("ring not drained after over-ack: count=%d bytes=%d", ptx.count, ptx.bytes)
	}
	if underRace {
		return // pool contents are not deterministic under race; accounting above is the contract
	}
	drained := arqDrainPool(n, 10)
	for marker := byte(10); marker <= 14; marker++ {
		if got := arqContains(drained, marker); got != 1 {
			t.Fatalf("marker %d returned %d times, want exactly 1", marker, got)
		}
	}
	if len(drained) != 5 {
		t.Fatalf("drained %d buffers, want 5", len(drained))
	}
}

// TestARQDropSingleReturn verifies arqDrop returns the buffer exactly once
// and tolerates unknown sequences.
func TestARQDropSingleReturn(t *testing.T) {
	n := arqTestNode(t)
	const dst = "1112131415161718191a1b1c1d1e1f20"
	for i := 0; i < 3; i++ {
		buf := n.framePool.Get().([]byte)[:300]
		buf[0] = byte(20 + i)
		binary.BigEndian.PutUint64(buf[41:49], uint64(30+i))
		n.arqRegister(dst, buf)
	}
	n.arqDrop(dst, 31)
	n.arqDrop(dst, 999) // unknown: no-op
	ptx := n.arqTxGet(dst)
	if ptx.count != 3 { // tombstone stays in the ring
		t.Fatalf("count=%d want 3 (tombstoned entry kept)", ptx.count)
	}
	if ptx.bytes != 2*300 {
		t.Fatalf("bytes=%d want 600 after one drop", ptx.bytes)
	}
	// ACK must skip the tombstone and release the two live frames without
	// returning the dropped buffer a second time.
	n.arqAck(dst, 100)
	if ptx.count != 0 || ptx.bytes != 0 {
		t.Fatalf("ring not drained by ack: count=%d bytes=%d", ptx.count, ptx.bytes)
	}
	if underRace {
		return // pool contents are not deterministic under race; accounting above is the contract
	}
	drained := arqDrainPool(n, 10)
	if len(drained) != 3 {
		t.Fatalf("drained %d buffers, want 3", len(drained))
	}
	for marker := byte(20); marker <= 22; marker++ {
		if got := arqContains(drained, marker); got != 1 {
			t.Fatalf("marker %d returned %d times, want exactly 1", marker, got)
		}
	}
}

// TestARQEviction verifies the byte budget caps retention and evicted buffers
// go back to the pool exactly once.
func TestARQEviction(t *testing.T) {
	n := arqTestNode(t)
	const dst = "2122232425262728292a2b2c2d2e2f30"
	// 400 frames x 1439 B = 575 KB > the 512 KB budget: the oldest frames
	// must be evicted until the budget holds.
	const count = 400
	for i := 0; i < count; i++ {
		buf := n.framePool.Get().([]byte)[:maxFastFrame]
		buf[0] = 1 // marker only; seq distinguishes
		binary.BigEndian.PutUint64(buf[41:49], uint64(i))
		n.arqRegister(dst, buf)
	}
	ptx := n.arqTxGet(dst)
	if ptx.bytes > arqRingBytesPerPeer {
		t.Fatalf("bytes=%d exceeds budget %d", ptx.bytes, arqRingBytesPerPeer)
	}
	if ptx.count >= count {
		t.Fatalf("count=%d: eviction did not happen", ptx.count)
	}
	// Evicted buffers were returned during the registration loop and partly
	// reused by subsequent Gets; drain whatever leftovers remain and require
	// them to be distinct arrays (a double-return would surface as a repeat).
	if underRace {
		return // pool contents are not deterministic under race; accounting above is the contract
	}
	leftovers := arqDrainPool(n, 64)
	seen := make(map[uintptr]int)
	for _, b := range leftovers {
		seen[uintptr(unsafe.Pointer(unsafe.SliceData(b)))]++
	}
	for p, c := range seen {
		if c != 1 {
			t.Fatalf("evicted buffer %x returned %d times to the pool", p, c)
		}
	}
	// Now ACK everything: exactly the live entries come back, each once.
	live := ptx.count
	n.arqAck(dst, ^uint64(0))
	if ptx.count != 0 || ptx.bytes != 0 {
		t.Fatalf("ring not drained by ack: count=%d bytes=%d", ptx.count, ptx.bytes)
	}
	drained := arqDrainPool(n, live+8)
	if len(drained) != live {
		t.Fatalf("drained %d buffers after ack, want exactly %d live", len(drained), live)
	}
	for _, b := range drained {
		seen[uintptr(unsafe.Pointer(unsafe.SliceData(b)))]++
	}
	for p, c := range seen {
		if c != 1 {
			t.Fatalf("buffer %x appears %d times across pool drains", p, c)
		}
	}
}

// TestARQExpiry verifies stale retained frames are released by the sweep's
// expiry pass (the tick counter is advanced instead of sleeping).
func TestARQExpiry(t *testing.T) {
	n := arqTestNode(t)
	const dst = "3132333435363738393a3b3c3d3e3f40"
	for i := 0; i < 3; i++ {
		buf := n.framePool.Get().([]byte)[:300]
		buf[0] = byte(40 + i)
		binary.BigEndian.PutUint64(buf[41:49], uint64(50+i))
		n.arqRegister(dst, buf)
	}
	ptx := n.arqTxGet(dst)
	n.arqTick.Add(arqExpireTicks)
	n.arqExpirePeer(dst, n.arqTick.Load())
	if ptx.count != 0 || ptx.bytes != 0 {
		t.Fatalf("ring not expired: count=%d bytes=%d", ptx.count, ptx.bytes)
	}
	if underRace {
		return // pool contents are not deterministic under race; accounting above is the contract
	}
	drained := arqDrainPool(n, 10)
	if len(drained) != 3 {
		t.Fatalf("drained %d buffers, want 3", len(drained))
	}
}

// TestARQGapNACK verifies the receive side: contiguous frames track, a gap
// survives the reordering window and produces a NACK naming exactly the
// missing sequence, while a premature gap does not NACK at all.
func TestARQGapNACK(t *testing.T) {
	a, b, _, _ := benchFrame(t)
	srcHex := []byte(a.id.ID)
	prefix := [4]byte{1, 2, 3, 4}
	b.arqRX(srcHex, arqFakeFrame(prefix, 1))
	b.arqRX(srcHex, arqFakeFrame(prefix, 2))
	b.arqRX(srcHex, arqFakeFrame(prefix, 4)) // gap {3}

	// Premature NACK check: within the reordering window nothing may be sent
	// except the cumulative ACK the receiver owes for seq 2.
	connA := a.conn
	connA.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	buf := make([]byte, 4096)
	for {
		size, _, err := connA.ReadFromUDP(buf)
		if err != nil {
			break // timeout: no NACK within the window, as required
		}
		p, _, e := a.decodeWirePacket(buf[:size])
		if e != nil {
			t.Fatalf("decode early packet: %v", e)
		}
		if p.Type == "ARQ_NACK" {
			t.Fatalf("NACK fired inside the reordering window: %v", p.Payload)
		}
	}

	// After the reordering window (one tick), the next observed frame must
	// NACK the aged gap.
	b.arqTick.Add(1)
	b.arqRX(srcHex, arqFakeFrame(prefix, 5))
	connA.SetReadDeadline(time.Now().Add(2 * time.Second))
	var nackSeqs []string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		connA.SetReadDeadline(deadline)
		size, _, err := connA.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no NACK received: %v", err)
		}
		p, _, e := a.decodeWirePacket(buf[:size])
		if e != nil {
			t.Fatalf("decode: %v", e)
		}
		if p.Type != "ARQ_NACK" {
			continue // the owed cumulative ACK
		}
		if p.Source != b.id.ID || p.Destination != a.id.ID {
			t.Fatalf("NACK addressing: src=%s dst=%s", p.Source, p.Destination)
		}
		raw, ok := p.Payload["seqs"].([]any)
		if !ok {
			t.Fatalf("NACK payload: %v", p.Payload)
		}
		for _, v := range raw {
			nackSeqs = append(nackSeqs, v.(string))
		}
		break
	}
	if len(nackSeqs) != 1 || nackSeqs[0] != "3" {
		t.Fatalf("NACK seqs = %v, want [3]", nackSeqs)
	}
	// The gap must now be tracked as pending until seq 3 arrives.
	st := b.arqRx[a.id.ID]
	st.mu.Lock()
	_, pending := st.gaps[uint64(3)]
	st.mu.Unlock()
	if !pending {
		t.Fatal("gap 3 not tracked as pending")
	}
}

// TestARQPrefixRebase verifies a peer restart (new random ID prefix) rebases
// the sequence tracker instead of manufacturing gaps out of the old sequence.
func TestARQPrefixRebase(t *testing.T) {
	a, b, _, _ := benchFrame(t)
	srcHex := []byte(a.id.ID)
	b.arqRX(srcHex, arqFakeFrame([4]byte{9, 9, 9, 9}, 100))
	b.arqRX(srcHex, arqFakeFrame([4]byte{7, 7, 7, 7}, 1)) // restarted peer
	st := b.arqRx[a.id.ID]
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.prefix != ([4]byte{7, 7, 7, 7}) {
		t.Fatalf("prefix not rebased: %v", st.prefix)
	}
	if len(st.gaps) != 0 {
		t.Fatalf("restart manufactured gaps: %v", st.gaps)
	}
	if st.nextSeq != 2 {
		t.Fatalf("nextSeq=%d want 2", st.nextSeq)
	}
}

// TestARQNackRetransmits verifies the sender side: a NACK retransmits the
// retained frame (TTL reset, same packet ID), the retry cap is enforced and
// the ring keeps its own copy (the send path copies).
func TestARQNackRetransmits(t *testing.T) {
	a, b, _, _ := benchFrame(t)
	frame := arqFakeFrame([4]byte{1, 2, 3, 4}, 42)
	frame[fastHeader] = 0xAB
	seq := a.arqRegister(b.id.ID, frame)
	if seq != 42 {
		t.Fatalf("registered seq=%d want 42", seq)
	}
	connB := b.conn
	readRetransmit := func() []byte {
		connB.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, maxFastFrame)
		size, _, err := connB.ReadFromUDP(buf)
		if err != nil {
			return nil
		}
		return buf[:size]
	}
	for i := 0; i < arqMaxRetries; i++ {
		a.arqNack(b.id.ID, []uint64{42})
		got := readRetransmit()
		if got == nil {
			t.Fatalf("retransmit %d not received", i+1)
		}
		if got[4] != protocol.DefaultTTL {
			t.Fatalf("retransmit %d TTL=%d want %d", i+1, got[4], protocol.DefaultTTL)
		}
		if binary.BigEndian.Uint64(got[41:49]) != 42 {
			t.Fatalf("retransmit %d wrong packet ID", i+1)
		}
	}
	// Retry cap: further NACKs must not retransmit.
	a.arqNack(b.id.ID, []uint64{42})
	if got := readRetransmit(); got != nil {
		t.Fatal("retransmission past the retry cap")
	}
	// The ring still holds the frame (the sends copied it).
	ptx := a.arqTxGet(b.id.ID)
	ptx.mu.Lock()
	held := ptx.count == 1 && ptx.ring[ptx.head].buf != nil
	ptx.mu.Unlock()
	if !held {
		t.Fatal("ring lost the frame it should still retain")
	}
}

// TestARQSendIPRegisters verifies sendIP hands the sealed frame to the TX ring
// and that the ring's sequence matches the frame's packet ID.
func TestARQSendIPRegisters(t *testing.T) {
	a, b, mkFrame, _ := benchFrame(t)
	frame := mkFrame(7)
	ptx := a.arqTxGet(b.id.ID)
	if ptx == nil || ptx.count != 1 {
		t.Fatalf("sendIP did not retain the frame: %+v", ptx)
	}
	ptx.mu.Lock()
	ringSeq := binary.BigEndian.Uint64(ptx.ring[ptx.head].buf[41:49])
	ptx.mu.Unlock()
	if ringSeq != binary.BigEndian.Uint64(frame[41:49]) {
		t.Fatalf("ring seq %d != frame seq", ringSeq)
	}
}

// TestARQDisabled verifies the kill switch: with arqEnabled false, sendIP
// falls back to the plain path and retains nothing.
func TestARQDisabled(t *testing.T) {
	old := arqEnabled
	arqEnabled = false
	defer func() { arqEnabled = old }()
	a, b, mkFrame, _ := benchFrame(t)
	mkFrame(1)
	if a.arqTxGet(b.id.ID) != nil || len(a.arqTx) != 0 {
		t.Fatal("ARQ registered a frame while disabled")
	}
}
