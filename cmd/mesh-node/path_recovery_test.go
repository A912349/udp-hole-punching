package main

import (
	"net"
	"sync"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

// TestPingAllProbesDeclaredEndpointForDegradedPeer reproduces the missing
// per-peer recovery path. A peer that has been silent for linkTimeout has a
// stale observed address: it most likely re-bound to a new one (mobile CGNAT,
// network switch). The keepalive probe must target the coordinator's declared
// endpoint so the peer is rediscovered within a single ping interval, instead
// of hammering the dead observed address until the slow helloAll round (90s,
// 300s on IoT) or the peer's own keepalive happens to fix the edge.
func TestPingAllProbesDeclaredEndpointForDegradedPeer(t *testing.T) {
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// declaredListener stands in for the peer at its fresh declared endpoint.
	// staleListener is a live socket at the peer's OLD observed address: a
	// probe sent there succeeds but never reaches the peer's new location.
	declaredListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no UDP socket: %v", err)
	}
	defer declaredListener.Close()
	staleListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no UDP socket: %v", err)
	}
	defer staleListener.Close()
	declared := declaredListener.LocalAddr().(*net.UDPAddr)
	stale := staleListener.LocalAddr().(*net.UDPAddr)

	selfConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no UDP socket: %v", err)
	}
	defer selfConn.Close()

	n := &node{
		id:       idA,
		conn:     selfConn,
		connMu:   sync.RWMutex{},
		dir:      map[string]*peer{idB.ID: {ID: idB.ID, Public: idB.Public}},
		neighbors: map[string]*peer{idB.ID: {
			ID: idB.ID, Public: idB.Public,
			Endpoint: declared.String(),
			// Observed address is the stale one; the peer has been silent far
			// beyond linkTimeout, so it is degraded and must be probed via the
			// declared endpoint.
			last:   stale,
			lastRX: time.Now().Add(-2 * linkTimeout),
		}},
		sharedKeys: map[string]cachedKey{},
		pings:      map[string]pingProbe{},
		pingMu:     sync.Mutex{},
	}
	n.pingAll()

	declaredListener.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	if _, _, err := declaredListener.ReadFromUDP(buf); err != nil {
		t.Fatalf("degraded peer was not probed at its declared endpoint: %v", err)
	}
}

// TestApplyTopologyDropsStaleObservedOnEndpointChange: when the coordinator
// pushes a changed declared endpoint for a peer, the previously observed
// address belongs to the old NAT mapping and must be dropped, so DATA and
// keepalives target the fresh endpoint immediately instead of the dead one.
func TestApplyTopologyDropsStaleObservedOnEndpointChange(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	n := &node{
		id: &protocol.Identity{ID: "fedcba9876543210fedcba9876543210"},
		neighbors: map[string]*peer{id: {
			ID: id, Endpoint: "198.51.100.7:40000",
			last:   &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 40000},
			lastRX: time.Now(),
		}},
		pendingLAN: map[string]*net.UDPAddr{},
	}
	// The coordinator reports the same peer with a NEW declared endpoint: it
	// re-registered from a different address.
	n.applyTopology(topology{Version: "v2", Neighbors: []peer{{
		ID: id, Endpoint: "203.0.113.9:40000",
	}}})
	p := n.neighbors[id]
	if p == nil {
		t.Fatal("peer vanished from the topology")
	}
	if p.Endpoint != "203.0.113.9:40000" {
		t.Fatalf("declared endpoint not updated: %v", p.Endpoint)
	}
	if p.last != nil {
		t.Fatalf("stale observed address must be dropped on endpoint change, got %v", p.last)
	}
	// Sanity: with an unchanged endpoint, a re-learned observed address is kept
	// (the drop must not cause a permanent flap once touch() relearns it).
	n.mu.Lock()
	n.neighbors[id].last = &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 40000}
	n.mu.Unlock()
	n.applyTopology(topology{Version: "v3", Neighbors: []peer{{
		ID: id, Endpoint: "203.0.113.9:40000",
	}}})
	if p := n.neighbors[id]; p.last == nil {
		t.Fatal("unchanged endpoint must keep a re-learned observed address")
	}
}
