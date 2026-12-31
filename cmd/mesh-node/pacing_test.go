package main

import (
	"context"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

func TestPacingCongested(t *testing.T) {
	cases := []struct {
		name string
		p    peer
		want bool
	}{
		{"stable cable link", peer{up: true, rttMS: 1, rttBaseMS: 1}, false},
		{"mild jitter below offset", peer{up: true, rttMS: 20, rttBaseMS: 10}, false}, // 20 < 10*2.0+50
		{"normal mobile load RTT", peer{up: true, rttMS: 90, rttBaseMS: 30}, false},   // 90 < 30*2.0+50: scheduling/buffering under load is not congestion
		{"sustained queue growth", peer{up: true, rttMS: 200, rttBaseMS: 50}, true},   // 200 > 50*2.0+50
		{"severe loss", peer{up: true, rttMS: 10, rttBaseMS: 10, lossEMA: 0.4}, true},
		{"link down", peer{up: false, rttMS: 500, rttBaseMS: 10}, false},
		{"no samples yet", peer{up: true, rttMS: 0, rttBaseMS: 0}, false},
		{"baseline missing", peer{up: true, rttMS: 500, rttBaseMS: 0}, false},
	}
	for _, tc := range cases {
		p := tc.p
		if got := pacingCongested(&p); got != tc.want {
			t.Errorf("%s: pacingCongested = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPacingStateMachine(t *testing.T) {
	old := pacingEnabled
	pacingEnabled = true
	defer func() { pacingEnabled = old }()
	// logf reads n.id.ID, so the bare node needs an identity.
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := &node{id: id}
	// Demand well above the rate floor so the AIMD steps stay observable.
	n.paceDemandBits.Store(math.Float64bits(400000))

	// One congested tick must not engage: a single jittery sample on a stable
	// link can never start pacing.
	n.updatePaceState(true)
	if n.paced.Load() {
		t.Fatal("engaged after a single congested tick")
	}
	// Second consecutive congested tick engages at the measured demand rate.
	n.updatePaceState(true)
	if !n.paced.Load() {
		t.Fatal("not engaged after two congested ticks")
	}
	if rate := math.Float64frombits(n.paceRateBits.Load()); rate != 400000 {
		t.Fatalf("engage rate = %v, want demand rate 400000", rate)
	}
	// Still congested while engaged: halve.
	n.updatePaceState(true)
	if rate := math.Float64frombits(n.paceRateBits.Load()); rate != 200000 {
		t.Fatalf("rate after decrease = %v, want 200000", rate)
	}
	// Clean ticks while engaged probe upward toward demand...
	n.updatePaceState(false)
	if rate := math.Float64frombits(n.paceRateBits.Load()); rate != 200000*paceIncreaseFactor {
		t.Fatalf("rate after increase = %v", rate)
	}
	// ...but never above the rate the application is actually pushing.
	n.paceDemandBits.Store(math.Float64bits(250000))
	n.updatePaceState(false)
	if rate := math.Float64frombits(n.paceRateBits.Load()); rate != 250000 {
		t.Fatalf("rate above demand = %v, want cap 250000", rate)
	}
	n.paceDemandBits.Store(math.Float64bits(400000))
	for i := 0; i < paceDisengageTicks-3; i++ {
		n.updatePaceState(false)
	}
	if !n.paced.Load() {
		t.Fatal("released before the clean streak reached the threshold")
	}
	// ...and release once the streak is long enough.
	n.updatePaceState(false)
	if n.paced.Load() {
		t.Fatal("not released after the full clean streak")
	}
	// A congested streak after release engages again, floored at the minimum.
	id2, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n2 := &node{id: id2}
	n2.updatePaceState(true)
	n2.updatePaceState(true)
	if !n2.paced.Load() {
		t.Fatal("not engaged without demand samples")
	}
	if rate := math.Float64frombits(n2.paceRateBits.Load()); rate != paceMinRateBytesPS {
		t.Fatalf("engage rate without demand = %v, want floor %v", rate, paceMinRateBytesPS)
	}
	for i := 0; i < 10; i++ {
		n2.updatePaceState(true)
	}
	if rate := math.Float64frombits(n2.paceRateBits.Load()); rate != paceMinRateBytesPS {
		t.Fatalf("rate fell below the floor: %v", rate)
	}
}

func TestPaceDemand(t *testing.T) {
	old := pacingEnabled
	pacingEnabled = true
	defer func() { pacingEnabled = old }()
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := &node{id: id}
	// The first active window seeds the EWMA with the instantaneous rate.
	n.paceEnqBytes.Add(500000)
	n.updatePaceDemand(time.Second)
	if got := math.Float64frombits(n.paceDemandBits.Load()); got != 500000 {
		t.Fatalf("first window demand = %v, want 500000", got)
	}
	// Later windows fold in with the configured smoothing.
	n.paceEnqBytes.Add(100000)
	n.updatePaceDemand(time.Second)
	want := 500000*paceDemandSmooth + 100000*(1-paceDemandSmooth)
	if got := math.Float64frombits(n.paceDemandBits.Load()); got != want {
		t.Fatalf("demand after second window = %v, want %v", got, want)
	}
	// An idle window (nothing enqueued) must not decay the estimate toward
	// zero: the next pacing episode would start far below real demand.
	before := math.Float64frombits(n.paceDemandBits.Load())
	n.updatePaceDemand(time.Second)
	if got := math.Float64frombits(n.paceDemandBits.Load()); got != before {
		t.Fatalf("idle window changed demand from %v to %v", before, got)
	}
}

// TestPacingDisabledByDefault verifies the shipped state: pacing off means
// congested ticks never engage it and no rate is ever stored.
func TestPacingDisabledByDefault(t *testing.T) {
	if pacingEnabled {
		t.Fatal("pacing should ship disabled")
	}
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := &node{id: id}
	for i := 0; i < 10; i++ {
		n.updatePaceState(true)
	}
	if n.paced.Load() {
		t.Fatal("pacing engaged while disabled")
	}
	if bits := n.paceRateBits.Load(); bits != 0 {
		t.Fatalf("rate stored while disabled: %v", math.Float64frombits(bits))
	}
}

func TestPaceBucket(t *testing.T) {
	// With a full burst of tokens, a small write passes immediately.
	b := paceBucket{rate: 1000, last: time.Now(), tokens: 100, engaged: true}
	start := time.Now()
	if !b.wait(context.Background(), 50) {
		t.Fatal("wait failed with tokens available")
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("burst write blocked %v", el)
	}
	// A write larger than the remaining tokens waits for the deficit to accrue.
	start = time.Now()
	if !b.wait(context.Background(), 200) {
		t.Fatal("wait failed")
	}
	if el := time.Since(start); el < 90*time.Millisecond {
		t.Fatalf("deficit write passed too fast: %v (want >= ~100ms)", el)
	}
	// Cancellation unblocks the wait and reports failure.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	b2 := paceBucket{rate: 10, last: time.Now(), tokens: 0, engaged: true}
	if b2.wait(ctx, 10000) {
		t.Fatal("wait succeeded after cancellation")
	}
}

// TestPacedSenderDeliversAll drives the real queued send path with pacing
// forced on at a low rate: every frame must still arrive exactly once, and
// the drain must be visibly rate-limited.
func TestPacedSenderDeliversAll(t *testing.T) {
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

	// Force pacing on at ~32 KB/s: 10 full frames (~14.4 KB) take ~0.45 s.
	a.paced.Store(true)
	a.paceRateBits.Store(math.Float64bits(32 << 10))

	payload := make([]byte, maxTUN)
	payload[0] = 0x45
	copy(payload[12:16], []byte{10, 77, 0, 5})
	copy(payload[16:20], []byte{10, 77, 0, 6})

	const packets = 10
	start := time.Now()
	for i := 0; i < packets; i++ {
		payload[20] = byte(i >> 24)
		payload[21] = byte(i >> 16)
		payload[22] = byte(i >> 8)
		payload[23] = byte(i)
		if !a.sendIP(idB.ID, payload) {
			t.Fatalf("send %d failed", i)
		}
	}
	openKey := b.sharedKeys[idA.ID].aead
	openAAD := []byte(idA.ID + ":" + idB.ID)
	seen := make(map[int]bool, packets)
	buf := make([]byte, 65536)
	deadline := time.Now().Add(15 * time.Second)
	for len(seen) < packets && time.Now().Before(deadline) {
		connB.SetReadDeadline(time.Now().Add(5 * time.Second))
		size, _, err := connB.ReadFromUDP(buf)
		if err != nil {
			break
		}
		var aad [77]byte
		plain, err := protocol.OpenBytesWithAEAD(openKey, buf[fastHeader:size], fastAAD(aad[:0], openAAD, buf[37:49]))
		if err != nil {
			t.Fatalf("open failed: %v", err)
		}
		// The sealed plaintext is the 12-byte fragment header plus the IP
		// packet, so the sequence written at payload[20:24] lands at plain[32:36].
		if len(plain) < 36 {
			t.Fatalf("frame too short: %d", len(plain))
		}
		seq := int(binary.BigEndian.Uint32(plain[32:36]))
		if seen[seq] {
			t.Fatalf("frame %d arrived twice", seq)
		}
		seen[seq] = true
	}
	elapsed := time.Since(start)
	if len(seen) != packets {
		t.Fatalf("received %d of %d paced frames", len(seen), packets)
	}
	// At 32 KB/s the 14.4 KB backlog cannot drain instantly; even the most
	// favourable batching interleaving runs out of burst tokens within the
	// first few frames, so the drain must take measurable time.
	if elapsed < 100*time.Millisecond {
		t.Fatalf("paced drain completed in %v; pacing not enforced", elapsed)
	}
}
