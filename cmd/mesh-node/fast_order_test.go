package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

// TestFastPathPreservesPerPeerOrder guards the per-source fast-queue
// sharding: every fast frame from one peer must reach the TUN in send order.
// When the workers shared a single queue, two of them could decrypt the same
// flow concurrently and enqueue their packets out of order; TCP read the
// reordering as loss and retransmitted on an otherwise clean path (observed
// in production as ~13% out-of-order datagrams and a Retr spike).
//
// The test forces two fast workers so the old race is reachable on any host,
// pumps a burst through the real sendIP -> UDP -> fast() -> deliver pipeline,
// and requires the TUN sequence to be strictly increasing (gaps from rare
// loopback drops are tolerated; inversions are not).
func TestFastPathPreservesPerPeerOrder(t *testing.T) {
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	tunA := &benchTUN{}
	tunB := &benchTUN{}
	tunB.record.Store(true)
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
	addrA := connA.LocalAddr().(*net.UDPAddr)
	addrB := connB.LocalAddr().(*net.UDPAddr)

	a := newBenchNode(idA, tunA, netip.AddrFrom4([4]byte{10, 77, 0, 5}), connA)
	nodeB := newBenchNode(idB, tunB, netip.AddrFrom4([4]byte{10, 77, 0, 6}), connB)
	// Force the multi-worker scenario the sharding fixes, regardless of the
	// host's GOMAXPROCS.
	a.c.fastWorkers = 2
	nodeB.c.fastWorkers = 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wireNodes(ctx, a, nodeB, addrA, addrB)

	go func() {
		buf := make([]byte, 65536)
		for {
			length, address, err := connB.ReadFromUDP(buf)
			if err != nil {
				return
			}
			owned := make([]byte, length)
			copy(owned, buf[:length])
			nodeB.enqueueFast(owned, address)
		}
	}()

	const total = 3000
	packet := make([]byte, 1279)
	packet[0] = 0x45
	copy(packet[12:16], []byte{10, 77, 0, 5})
	copy(packet[16:20], []byte{10, 77, 0, 6})

	sent := 0
	for sent < total {
		if sent-int(tunB.delivered.Load()) < 512 {
			binary.BigEndian.PutUint32(packet[24:28], uint32(sent))
			if a.sendIP(nodeB.id.ID, packet) {
				sent++
			}
			continue
		}
		time.Sleep(100 * time.Microsecond)
	}
	deadline := time.Now().Add(15 * time.Second)
	for tunB.delivered.Load() < int64(sent) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	tunB.mu.Lock()
	defer tunB.mu.Unlock()
	got := len(tunB.ordered)
	if got < sent*95/100 {
		t.Fatalf("delivered only %d of %d packets (queueDrops=%d deliveryDrops=%d)",
			got, sent, nodeB.stats.queueDrops.Load(), nodeB.stats.deliveryDrops.Load())
	}
	for i := 1; i < got; i++ {
		prev := binary.BigEndian.Uint32(tunB.ordered[i-1][24:28])
		cur := binary.BigEndian.Uint32(tunB.ordered[i][24:28])
		if cur <= prev {
			t.Fatalf("reordered at index %d: seq %d arrived after seq %d (need strictly increasing)", i, cur, prev)
		}
	}
}
