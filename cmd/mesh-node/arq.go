package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"strconv"
	"sync"
	"time"

	"home-udp-mesh/internal/protocol"
)

// Overlay ARQ for the fast data path.
//
// Mobile links lose bursts of frames during handovers and carrier
// congestion. Left alone, the inner TCP/QUIC stack reacts to that loss with
// its own much slower timer-driven recovery and window collapse. The mesh
// retransmits lost frames itself — orders of magnitude faster than the inner
// stack can react — so the tunnel behaves like a reliable link and the inner
// protocol keeps its congestion window.
//
// Design points:
//   - Retransmission reuses the original sealed frame: same packet ID, nonce
//     and keys. The receive-side dedup ring makes a late original harmless,
//     and AEAD authentication still applies. The TTL byte is rewritten so a
//     frame that previously rode a relay can hop again.
//   - The receiver tracks the contiguous sequence per sender (the low 8 bytes
//     of the packet ID) and NACKs gaps that survived a reordering window, so
//     out-of-order delivery does not trigger retransmissions.
//   - The sender keeps sealed frames in a bounded per-peer ring until a
//     cumulative ACK or expiry. The byte budget caps memory on small routers;
//     overflow evicts the oldest frames — reliability is best effort by
//     design, the inner protocol remains the final arbiter.
//   - A stable wired link never sees a gap: its ring drains on the next ACK
//     and the per-packet cost is one mutex per side — ARQ timing runs on a
//     coarse tick counter, never the real clock.
//
// Wire compatibility: ARQ_NACK/ARQ_ACK are ordinary authenticated control
// packets; older nodes ignore unknown types. A retransmission is an ordinary
// fast frame. Nothing here changes the fast frame format.

var arqEnabled = true

const (
	arqRingBytesPerPeer  = 512 << 10              // retention budget per peer (~350 frames)
	arqRingEntries       = 512                    // hard cap per peer ring
	arqSweepInterval     = 250 * time.Millisecond // tick period: re-NACK + expiry sweep
	arqAckIntervalTicks  = 1                      // receiver ACKs at most every tick (~250 ms)
	arqNackDelayTicks    = 1                      // reordering window in ticks before a gap is NACKed
	arqExpireTicks       = 12                     // unacknowledged frames expire after ~3 s
	arqMaxRetries        = 4                      // retransmissions per frame before giving up
	arqMaxNackSeqs       = 32                     // gaps per NACK packet
	arqMaxGapSpan        = 64                     // max missing sequences recorded per jump
	arqMaxNackPayloadLen = 4096                   // sanity cap on an inbound NACK list
)

// ARQ timing runs on n.arqTick, a coarse monotonic counter advanced once per
// arqSweepInterval. The per-packet paths (arqRegister, arqObserve) must never
// read the real clock: time.Now costs 70+ ns on VMs and TSC-less routers, and
// every ARQ decision below only needs a few hundred milliseconds of resolution.

type arqEntry struct {
	seq      uint64
	size     int
	buf      []byte // ring-owned frame buffer; returned to the pool exactly once
	sentTick uint64 // n.arqTick at registration; expiry compares ticks
	retries  int
}

// arqPeerTX is a fixed-size circular buffer of retained frames. Removals only
// ever happen at the head (ACK/expiry) or mid-ring via tombstones (drop), so
// the live region stays sorted by sequence.
type arqPeerTX struct {
	mu    sync.Mutex
	ring  [arqRingEntries]arqEntry
	head  int // index of the oldest slot
	count int
	bytes int
}

// arqPeerRX tracks one sender's receive sequence. The 4-byte ID prefix
// distinguishes peer restarts: the sender randomizes it per run, so a prefix
// change means the sequence restarted and old values must not look like gaps.
type arqPeerRX struct {
	mu           sync.Mutex
	prefix       [4]byte
	havePrefix   bool
	nextSeq      uint64            // next expected contiguous sequence
	highest      uint64            // highest sequence received (ahead of gaps)
	gaps         map[uint64]uint64 // missing sequence -> first observed tick
	ackedThrough uint64            // highest contiguous sequence already ACKed
	lastACKTick  uint64
	lastNACKTick uint64
}

// arqRxCache caches the last peer's RX state so the fast path avoids the map
// lookup (and its string key) for the common case of bursty same-peer frames.
type arqRxCache struct {
	id    [32]byte // hex source ID, for the lock-free compare
	idStr string   // same ID as the map key, so ACK/NACK sends need no lookup
	st    *arqPeerRX
}

// arqTxFor returns the peer's TX ring, creating it on first use.
func (n *node) arqTxFor(dst string) *arqPeerTX {
	n.arqMu.RLock()
	ptx := n.arqTx[dst]
	n.arqMu.RUnlock()
	if ptx != nil {
		return ptx
	}
	n.arqMu.Lock()
	if n.arqTx == nil {
		n.arqTx = make(map[string]*arqPeerTX)
	}
	ptx = n.arqTx[dst]
	if ptx == nil {
		ptx = &arqPeerTX{}
		n.arqTx[dst] = ptx
	}
	n.arqMu.Unlock()
	return ptx
}

func (n *node) arqTxGet(dst string) *arqPeerTX {
	n.arqMu.RLock()
	ptx := n.arqTx[dst]
	n.arqMu.RUnlock()
	return ptx
}

func (n *node) arqRxFor(src string) *arqPeerRX {
	n.arqMu.RLock()
	prx := n.arqRx[src]
	n.arqMu.RUnlock()
	if prx != nil {
		return prx
	}
	n.arqMu.Lock()
	if n.arqRx == nil {
		n.arqRx = make(map[string]*arqPeerRX)
	}
	prx = n.arqRx[src]
	if prx == nil {
		prx = &arqPeerRX{}
		n.arqRx[src] = prx
	}
	n.arqMu.Unlock()
	return prx
}

// arqRegister retains a sealed frame for possible retransmission and returns
// its sequence number (the low 8 bytes of the packet ID). The ring takes
// ownership of pkt: the buffer is returned to the pool exactly once, on ACK,
// expiry, eviction or arqDrop.
func (n *node) arqRegister(dst string, pkt []byte) uint64 {
	seq := binary.BigEndian.Uint64(pkt[41:49])
	ptx := n.arqTxFor(dst)
	ptx.mu.Lock()
	// Evict oldest frames while the ring is full or over budget. Frames are
	// far smaller than the budget, so this always makes room.
	for ptx.count > 0 && (ptx.count >= arqRingEntries || ptx.bytes+len(pkt) > arqRingBytesPerPeer) {
		old := &ptx.ring[ptx.head]
		if old.buf != nil {
			n.returnFrame(old.buf)
			n.stats.arqEvictions.Add(1)
			ptx.bytes -= old.size
			old.buf = nil
		}
		ptx.head = (ptx.head + 1) % arqRingEntries
		ptx.count--
	}
	ptx.ring[(ptx.head+ptx.count)%arqRingEntries] = arqEntry{seq: seq, size: len(pkt), buf: pkt, sentTick: n.arqTick.Load()}
	ptx.count++
	ptx.bytes += len(pkt)
	ptx.mu.Unlock()
	return seq
}

// arqDrop removes one frame from the ring after a send failure, leaving a
// tombstone (mid-ring compaction would reorder the live entries).
func (n *node) arqDrop(dst string, seq uint64) {
	ptx := n.arqTxGet(dst)
	if ptx == nil {
		return
	}
	ptx.mu.Lock()
	for i := 0; i < ptx.count; i++ {
		e := &ptx.ring[(ptx.head+i)%arqRingEntries]
		if e.buf != nil && e.seq == seq {
			n.returnFrame(e.buf)
			ptx.bytes -= e.size
			e.buf = nil
			e.seq = 0
			break
		}
	}
	ptx.mu.Unlock()
}

// arqAck releases every retained frame up to and including through, which the
// peer reports as contiguously received.
func (n *node) arqAck(dst string, through uint64) {
	ptx := n.arqTxGet(dst)
	if ptx == nil {
		return
	}
	ptx.mu.Lock()
	for ptx.count > 0 {
		e := &ptx.ring[ptx.head]
		if e.buf == nil {
			// Tombstone from arqDrop: advance past it.
			ptx.head = (ptx.head + 1) % arqRingEntries
			ptx.count--
			continue
		}
		if e.seq > through {
			break
		}
		n.returnFrame(e.buf)
		ptx.bytes -= e.size
		e.buf = nil
		ptx.head = (ptx.head + 1) % arqRingEntries
		ptx.count--
	}
	ptx.mu.Unlock()
}

// arqNack retransmits ring frames whose sequences the peer reported missing.
// The send path copies the buffer, so the ring keeps its own copy for later
// attempts. Frames already retried arqMaxRetries times go inert until expiry;
// a failed send (dead path) leaves the frame in the ring for a later NACK.
func (n *node) arqNack(dst string, seqs []uint64) {
	ptx := n.arqTxGet(dst)
	if ptx == nil || len(seqs) == 0 {
		return
	}
	resend := make([][]byte, 0, len(seqs))
	ptx.mu.Lock()
	for i := 0; i < ptx.count; i++ {
		e := &ptx.ring[(ptx.head+i)%arqRingEntries]
		if e.buf == nil || e.retries >= arqMaxRetries {
			continue
		}
		for _, s := range seqs {
			if e.seq == s {
				e.retries++
				resend = append(resend, e.buf)
				break
			}
		}
	}
	ptx.mu.Unlock()
	for _, buf := range resend {
		// TTL is outside the sealed region; a frame that previously lost hops
		// to a relay must be able to hop again.
		buf[4] = protocol.DefaultTTL
		n.sendFast(dst, buf)
	}
	n.stats.arqRetransmits.Add(uint64(len(resend)))
}

// arqRX feeds one authenticated frame into the receiver's sequence tracking.
// Called from the fast worker after dedup, so every frame here is new.
func (n *node) arqRX(srcHex []byte, pkt []byte) {
	if !arqEnabled || len(srcHex) != 32 || len(pkt) < 49 {
		return
	}
	if c := n.arqRxCache.Load(); c != nil && bytes.Equal(c.id[:], srcHex) {
		n.arqObserve(c.st, c.idStr, pkt)
		return
	}
	var id [32]byte
	copy(id[:], srcHex)
	idStr := string(srcHex)
	st := n.arqRxFor(idStr)
	n.arqRxCache.Store(&arqRxCache{id: id, idStr: idStr, st: st})
	n.arqObserve(st, idStr, pkt)
}

// arqObserve updates one peer's receive state and emits a cumulative ACK or a
// delayed NACK when the state changed. The caller must not hold st.mu.
func (n *node) arqObserve(st *arqPeerRX, peerID string, pkt []byte) {
	seq := binary.BigEndian.Uint64(pkt[41:49])
	var prefix [4]byte
	copy(prefix[:], pkt[37:41])
	st.mu.Lock()
	tick := n.arqTick.Load()
	if !st.havePrefix || st.prefix != prefix {
		// First frame from this peer, or the peer restarted with a new random
		// prefix: rebase so the old sequence space does not look like gaps.
		st.prefix = prefix
		st.havePrefix = true
		st.nextSeq = seq + 1
		st.highest = seq
		st.gaps = nil
		st.ackedThrough = seq
		st.lastACKTick = tick
		st.lastNACKTick = tick
		st.mu.Unlock()
		return
	}
	switch {
	case seq == st.nextSeq:
		st.nextSeq++
		st.advance(tick)
	case seq > st.nextSeq:
		if seq > st.highest {
			st.highest = seq
		}
		// The missing sequences are the ones between nextSeq and this frame.
		st.insertMissing(tick, st.nextSeq, seq-1)
	}
	st.expireGaps(tick)
	acked := st.nextSeq - 1
	sendACK := acked > st.ackedThrough && tick-st.lastACKTick >= arqAckIntervalTicks
	if sendACK {
		st.ackedThrough = acked
		st.lastACKTick = tick
	}
	var nack []uint64
	if len(st.gaps) > 0 && tick-st.lastNACKTick >= arqAckIntervalTicks {
		for s, first := range st.gaps {
			// Only gaps older than the reordering window: mobile paths
			// reorder, and a premature NACK would waste airtime retransmitting
			// frames that are merely late.
			if tick-first >= arqNackDelayTicks && len(nack) < arqMaxNackSeqs {
				nack = append(nack, s)
			}
		}
		if len(nack) > 0 {
			st.lastNACKTick = tick
		}
	}
	st.mu.Unlock()
	if sendACK {
		n.sendARQACK(peerID, acked)
	}
	if len(nack) > 0 {
		n.sendARQNACK(peerID, nack)
	}
}

// insertMissing records the missing sequences in [lo, hi]. A huge jump (a
// burst loss) is capped at arqMaxGapSpan entries; the remainder is re-armed
// by advance once the recorded holes fill, so memory stays bounded.
func (st *arqPeerRX) insertMissing(tick, lo, hi uint64) {
	if hi < lo {
		return
	}
	if hi-lo+1 > arqMaxGapSpan {
		hi = lo + arqMaxGapSpan - 1
	}
	if st.gaps == nil {
		st.gaps = make(map[uint64]uint64, arqMaxGapSpan)
	}
	for s := lo; s <= hi; s++ {
		if _, ok := st.gaps[s]; !ok {
			st.gaps[s] = tick
		}
	}
}

// advance consumes gaps contiguous with nextSeq, then re-arms the tracker when
// received-ahead frames remain unaccounted for (the capped-jump case). The
// caller must hold st.mu.
func (st *arqPeerRX) advance(tick uint64) {
	for {
		if _, ok := st.gaps[st.nextSeq]; !ok {
			break
		}
		delete(st.gaps, st.nextSeq)
		st.nextSeq++
	}
	if st.nextSeq <= st.highest && len(st.gaps) == 0 {
		st.insertMissing(tick, st.nextSeq, st.highest-1)
	}
}

// expireGaps drops gaps older than the retention window. A hole sitting at
// nextSeq is declared lost (nextSeq advances past it) so ACK bookkeeping moves
// on and a NACK for a frame the sender has given up on cannot loop forever.
// The caller must hold st.mu.
func (st *arqPeerRX) expireGaps(tick uint64) {
	if len(st.gaps) == 0 {
		return
	}
	for s, first := range st.gaps {
		if tick-first >= arqExpireTicks {
			delete(st.gaps, s)
			if s == st.nextSeq {
				st.nextSeq++
				st.advance(tick)
			}
		}
	}
}

func (n *node) sendARQACK(dst string, through uint64) {
	p := protocol.NewPacket("ARQ_ACK", n.id.ID, dst, map[string]any{"through": strconv.FormatUint(through, 10)})
	n.send(p)
	n.stats.arqAcks.Add(1)
}

func (n *node) sendARQNACK(dst string, seqs []uint64) {
	strs := make([]string, len(seqs))
	for i, s := range seqs {
		strs[i] = strconv.FormatUint(s, 10)
	}
	p := protocol.NewPacket("ARQ_NACK", n.id.ID, dst, map[string]any{"seqs": strs})
	n.send(p)
	n.stats.arqNacks.Add(1)
}

// arqLoop is the periodic side of ARQ: re-NACK persistent gaps, expire stale
// retained frames and drop state for peers that left the neighbor table.
func (n *node) arqLoop(ctx context.Context) {
	ticker := time.NewTicker(arqSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n.arqTick.Add(1)
			n.arqSweep()
		}
	}
}

func (n *node) arqSweep() {
	if !arqEnabled {
		return
	}
	type rxEntry struct {
		id string
		st *arqPeerRX
	}
	n.arqMu.RLock()
	txPeers := make([]string, 0, len(n.arqTx))
	for id := range n.arqTx {
		txPeers = append(txPeers, id)
	}
	rxPeers := make([]rxEntry, 0, len(n.arqRx))
	for id, st := range n.arqRx {
		rxPeers = append(rxPeers, rxEntry{id: id, st: st})
	}
	n.arqMu.RUnlock()

	tick := n.arqTick.Load()
	for _, id := range txPeers {
		n.arqExpirePeer(id, tick)
	}
	for _, r := range rxPeers {
		r.st.mu.Lock()
		r.st.expireGaps(tick)
		var nack []uint64
		if len(r.st.gaps) > 0 && tick-r.st.lastNACKTick >= arqAckIntervalTicks {
			for s, first := range r.st.gaps {
				if tick-first >= arqNackDelayTicks && len(nack) < arqMaxNackSeqs {
					nack = append(nack, s)
				}
			}
			if len(nack) > 0 {
				r.st.lastNACKTick = tick
			}
		}
		r.st.mu.Unlock()
		if len(nack) > 0 {
			n.sendARQNACK(r.id, nack)
		}
	}

	// Drop state for peers that left the neighbor table. The single-slot RX
	// cache may point at a deleted state; invalidate it so the next frame
	// rebuilds from the (fresh) map entry.
	n.mu.RLock()
	var staleTX, staleRX []string
	for id := range n.arqTx {
		if _, ok := n.neighbors[id]; !ok {
			staleTX = append(staleTX, id)
		}
	}
	for id := range n.arqRx {
		if _, ok := n.neighbors[id]; !ok {
			staleRX = append(staleRX, id)
		}
	}
	n.mu.RUnlock()
	if len(staleTX) > 0 || len(staleRX) > 0 {
		n.arqMu.Lock()
		for _, id := range staleTX {
			delete(n.arqTx, id)
		}
		for _, id := range staleRX {
			delete(n.arqRx, id)
		}
		n.arqMu.Unlock()
		if len(staleRX) > 0 {
			if c := n.arqRxCache.Load(); c != nil {
				for _, id := range staleRX {
					if string(c.id[:]) == id {
						n.arqRxCache.Store(nil)
						break
					}
				}
			}
		}
	}
}

// arqExpirePeer releases retained frames whose lifetime has passed. Removal
// is head-only: sentTick is ascending with sequence, so tombstones are skipped
// and the live region stays sorted.
func (n *node) arqExpirePeer(dst string, tick uint64) {
	ptx := n.arqTxGet(dst)
	if ptx == nil {
		return
	}
	ptx.mu.Lock()
	for ptx.count > 0 {
		e := &ptx.ring[ptx.head]
		if e.buf == nil {
			ptx.head = (ptx.head + 1) % arqRingEntries
			ptx.count--
			continue
		}
		if tick-e.sentTick < arqExpireTicks {
			break
		}
		n.returnFrame(e.buf)
		ptx.bytes -= e.size
		e.buf = nil
		ptx.head = (ptx.head + 1) % arqRingEntries
		ptx.count--
	}
	ptx.mu.Unlock()
}

// arqHandleNACK is the control-path entry point for an inbound ARQ_NACK.
func (n *node) arqHandleNACK(p protocol.Packet) {
	raw, ok := p.Payload["seqs"].([]any)
	if !ok || len(raw) == 0 || len(raw) > arqMaxNackPayloadLen {
		return
	}
	seqs := make([]uint64, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			return
		}
		u, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return
		}
		seqs = append(seqs, u)
	}
	n.arqNack(p.Source, seqs)
}

// arqHandleACK is the control-path entry point for an inbound ARQ_ACK.
func (n *node) arqHandleACK(p protocol.Packet) {
	s, ok := p.Payload["through"].(string)
	if !ok {
		return
	}
	through, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return
	}
	n.arqAck(p.Source, through)
}
